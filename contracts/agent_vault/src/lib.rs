#![no_std]

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, token, Address, Bytes,
    BytesN, Env,
};

const SECONDS_PER_DAY: u64 = 86_400;
const INSTANCE_LIFETIME_THRESHOLD: u32 = 17_280; // ~1 day
const INSTANCE_BUMP_AMOUNT: u32 = 518_400; // ~30 days
const PQ_DOMAIN_PREFIX: &[u8] = b"FLINT-ORBIT-PQ-REVOKE-V1|";
const PQ_CONTEXT: &[u8] = b"flint-orbit-v1";

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum VaultError {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    InvalidPolicy = 3,
    InvalidAmount = 4,
    InvalidDeadline = 5,
    Unauthorized = 6,
    VaultRevoked = 7,
    LeaseExpired = 8,
    PerTxCapExceeded = 9,
    DailyCapExceeded = 10,
    InsufficientBalance = 11,
    EscrowAlreadyExists = 12,
    EscrowNotFound = 13,
    EscrowNotOpen = 14,
    DeadlineNotReached = 15,
    PqGuardNotConfigured = 16,
    InvalidNonce = 17,
    MathOverflow = 18,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EscrowStatus {
    Open,
    Released,
    Refunded,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultConfig {
    pub owner: Address,
    pub agent: Address,
    pub token: Address,
    pub per_tx_cap: i128,
    pub daily_cap: i128,
    pub lease_end_ts: u64,
    pub revoked: bool,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EscrowRecord {
    pub payee: Address,
    pub amount: i128,
    pub created_ts: u64,
    pub deadline_ts: u64,
    pub spec_hash: BytesN<32>,
    pub status: EscrowStatus,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultBalances {
    pub total: i128,
    pub locked: i128,
    pub unlocked: i128,
}

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Config,
    DailySpend(u64),
    TotalLocked,
    Escrow(BytesN<32>),
    EscrowCount,
    PqOwnerKey,
    PqNonce,
}

#[contractevent]
pub struct VaultInitialized {
    #[topic]
    pub owner: Address,
    #[topic]
    pub agent: Address,
    pub token: Address,
    pub per_tx_cap: i128,
    pub daily_cap: i128,
    pub lease_end_ts: u64,
}

#[contractevent]
pub struct Deposited {
    #[topic]
    pub from: Address,
    pub amount: i128,
}

#[contractevent]
pub struct EscrowCreated {
    #[topic]
    pub task_id: BytesN<32>,
    #[topic]
    pub payee: Address,
    pub amount: i128,
    pub deadline_ts: u64,
    pub spec_hash: BytesN<32>,
}

#[contractevent]
pub struct EscrowReleased {
    #[topic]
    pub task_id: BytesN<32>,
    #[topic]
    pub payee: Address,
    pub amount: i128,
    pub caller: Address,
}

#[contractevent]
pub struct EscrowRefunded {
    #[topic]
    pub task_id: BytesN<32>,
    pub amount: i128,
    pub caller: Address,
}

#[contractevent]
pub struct VaultRevoked {
    #[topic]
    pub owner: Address,
    pub swept_amount: i128,
    pub post_quantum: bool,
}

#[contractevent]
pub struct PolicyUpdated {
    #[topic]
    pub owner: Address,
    pub per_tx_cap: i128,
    pub daily_cap: i128,
    pub lease_end_ts: u64,
}

#[contractevent]
pub struct PqGuardConfigured {
    #[topic]
    pub owner: Address,
    pub key_sha256: BytesN<32>,
}

#[contract]
pub struct AgentVault;

fn bump_instance(env: &Env) {
    env.storage()
        .instance()
        .extend_ttl(INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);
}

fn read_config(env: &Env) -> Result<VaultConfig, VaultError> {
    env.storage()
        .instance()
        .get(&DataKey::Config)
        .ok_or(VaultError::NotInitialized)
}

fn read_total_locked(env: &Env) -> i128 {
    env.storage()
        .instance()
        .get(&DataKey::TotalLocked)
        .unwrap_or(0)
}

fn day_bucket(ts: u64) -> u64 {
    ts / SECONDS_PER_DAY
}

fn token_client<'a>(env: &'a Env, token: &Address) -> token::Client<'a> {
    token::Client::new(env, token)
}

fn execute_revoke(env: &Env, cfg: &mut VaultConfig, post_quantum: bool) -> Result<i128, VaultError> {
    cfg.revoked = true;
    env.storage().instance().set(&DataKey::Config, cfg);

    let client = token_client(env, &cfg.token);
    let balance = client.balance(&env.current_contract_address());
    let locked = read_total_locked(env);
    let unlocked = balance.saturating_sub(locked).max(0);

    if unlocked > 0 {
        client.transfer(&env.current_contract_address(), &cfg.owner, &unlocked);
    }

    VaultRevoked {
        owner: cfg.owner.clone(),
        swept_amount: unlocked,
        post_quantum,
    }
    .publish(env);

    bump_instance(env);
    Ok(unlocked)
}

/// Builds the exact domain-separated byte message verified by CAP-0087 ML-DSA-44:
/// `FLINT-ORBIT-PQ-REVOKE-V1|<56-byte C... contract address>|<8-byte big-endian nonce>`
fn build_pq_revoke_message(env: &Env, nonce: u64) -> Bytes {
    let mut msg = Bytes::from_slice(env, PQ_DOMAIN_PREFIX);
    let addr_str = env.current_contract_address().to_string();
    let mut addr_buf = [0u8; 56];
    let len = addr_str.len() as usize;
    let slice = &mut addr_buf[..len.min(56)];
    addr_str.copy_into_slice(slice);
    msg.extend_from_slice(slice);
    msg.extend_from_slice(b"|");
    msg.extend_from_slice(&nonce.to_be_bytes());
    msg
}

#[contractimpl]
impl AgentVault {
    /// Initializes the vault with immutable owner/agent/token bindings, spending caps, and lease expiry.
    pub fn init(
        env: Env,
        owner: Address,
        agent: Address,
        token: Address,
        per_tx_cap: i128,
        daily_cap: i128,
        lease_end_ts: u64,
    ) -> Result<(), VaultError> {
        if env.storage().instance().has(&DataKey::Config) {
            return Err(VaultError::AlreadyInitialized);
        }
        owner.require_auth();

        let now = env.ledger().timestamp();
        if per_tx_cap <= 0 || daily_cap < per_tx_cap || lease_end_ts <= now {
            return Err(VaultError::InvalidPolicy);
        }

        let cfg = VaultConfig {
            owner: owner.clone(),
            agent: agent.clone(),
            token: token.clone(),
            per_tx_cap,
            daily_cap,
            lease_end_ts,
            revoked: false,
        };

        env.storage().instance().set(&DataKey::Config, &cfg);
        env.storage().instance().set(&DataKey::TotalLocked, &0i128);
        env.storage().instance().set(&DataKey::EscrowCount, &0u64);
        env.storage().instance().set(&DataKey::PqNonce, &0u64);

        VaultInitialized {
            owner,
            agent,
            token,
            per_tx_cap,
            daily_cap,
            lease_end_ts,
        }
        .publish(&env);

        bump_instance(&env);
        Ok(())
    }

    /// Deposits SEP-41 tokens into the vault.
    pub fn deposit(env: Env, from: Address, amount: i128) -> Result<(), VaultError> {
        let cfg = read_config(&env)?;
        if amount <= 0 {
            return Err(VaultError::InvalidAmount);
        }
        from.require_auth();

        token_client(&env, &cfg.token).transfer(&from, &env.current_contract_address(), &amount);

        Deposited { from, amount }.publish(&env);
        bump_instance(&env);
        Ok(())
    }

    /// Creates a policy-capped escrow for an autonomous agent task (e.g., x402 paid API/task).
    /// Enforces: agent auth, non-revoked status, active lease clock, per-tx cap, daily cap, and unlocked balance.
    pub fn create_escrow(
        env: Env,
        task_id: BytesN<32>,
        payee: Address,
        amount: i128,
        deadline_ts: u64,
        spec_hash: BytesN<32>,
    ) -> Result<(), VaultError> {
        let cfg = read_config(&env)?;
        cfg.agent.require_auth();

        if cfg.revoked {
            return Err(VaultError::VaultRevoked);
        }

        let now = env.ledger().timestamp();
        if now > cfg.lease_end_ts {
            return Err(VaultError::LeaseExpired);
        }
        if amount <= 0 {
            return Err(VaultError::InvalidAmount);
        }
        if amount > cfg.per_tx_cap {
            return Err(VaultError::PerTxCapExceeded);
        }
        if deadline_ts <= now {
            return Err(VaultError::InvalidDeadline);
        }

        let escrow_key = DataKey::Escrow(task_id.clone());
        if env.storage().persistent().has(&escrow_key) {
            return Err(VaultError::EscrowAlreadyExists);
        }

        let day = day_bucket(now);
        let spend_key = DataKey::DailySpend(day);
        let spent_today: i128 = env.storage().persistent().get(&spend_key).unwrap_or(0);
        let new_spent = spent_today
            .checked_add(amount)
            .ok_or(VaultError::MathOverflow)?;
        if new_spent > cfg.daily_cap {
            return Err(VaultError::DailyCapExceeded);
        }

        let balance = token_client(&env, &cfg.token).balance(&env.current_contract_address());
        let locked = read_total_locked(&env);
        let unlocked = balance.saturating_sub(locked);
        if unlocked < amount {
            return Err(VaultError::InsufficientBalance);
        }

        let new_locked = locked.checked_add(amount).ok_or(VaultError::MathOverflow)?;
        let count: u64 = env
            .storage()
            .instance()
            .get(&DataKey::EscrowCount)
            .unwrap_or(0);
        let new_count = count.checked_add(1).ok_or(VaultError::MathOverflow)?;

        let record = EscrowRecord {
            payee: payee.clone(),
            amount,
            created_ts: now,
            deadline_ts,
            spec_hash: spec_hash.clone(),
            status: EscrowStatus::Open,
        };

        env.storage().persistent().set(&spend_key, &new_spent);
        env.storage().persistent().set(&escrow_key, &record);
        env.storage()
            .persistent()
            .extend_ttl(&spend_key, INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);
        env.storage()
            .persistent()
            .extend_ttl(&escrow_key, INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);

        env.storage()
            .instance()
            .set(&DataKey::TotalLocked, &new_locked);
        env.storage()
            .instance()
            .set(&DataKey::EscrowCount, &new_count);

        EscrowCreated {
            task_id,
            payee,
            amount,
            deadline_ts,
            spec_hash,
        }
        .publish(&env);

        bump_instance(&env);
        Ok(())
    }

    /// Releases an open escrow to its payee. Callable by the agent (while vault is active) or by the owner.
    pub fn release_escrow(
        env: Env,
        caller: Address,
        task_id: BytesN<32>,
    ) -> Result<(), VaultError> {
        let cfg = read_config(&env)?;
        caller.require_auth();

        let is_owner = caller == cfg.owner;
        let is_agent = caller == cfg.agent;
        if !is_owner && !is_agent {
            return Err(VaultError::Unauthorized);
        }
        if is_agent && cfg.revoked {
            return Err(VaultError::VaultRevoked);
        }

        let escrow_key = DataKey::Escrow(task_id.clone());
        let mut record: EscrowRecord = env
            .storage()
            .persistent()
            .get(&escrow_key)
            .ok_or(VaultError::EscrowNotFound)?;
        if record.status != EscrowStatus::Open {
            return Err(VaultError::EscrowNotOpen);
        }

        record.status = EscrowStatus::Released;
        env.storage().persistent().set(&escrow_key, &record);
        env.storage()
            .persistent()
            .extend_ttl(&escrow_key, INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);

        let locked = read_total_locked(&env);
        let new_locked = locked.saturating_sub(record.amount);
        env.storage()
            .instance()
            .set(&DataKey::TotalLocked, &new_locked);

        token_client(&env, &cfg.token).transfer(
            &env.current_contract_address(),
            &record.payee,
            &record.amount,
        );

        EscrowReleased {
            task_id,
            payee: record.payee,
            amount: record.amount,
            caller,
        }
        .publish(&env);

        bump_instance(&env);
        Ok(())
    }

    /// Refunds an open escrow back to the vault's unlocked balance.
    /// Callable anytime by the owner, or by the agent after the escrow deadline has passed.
    pub fn refund_escrow(
        env: Env,
        caller: Address,
        task_id: BytesN<32>,
    ) -> Result<(), VaultError> {
        let cfg = read_config(&env)?;
        caller.require_auth();

        let is_owner = caller == cfg.owner;
        let is_agent = caller == cfg.agent;
        if !is_owner && !is_agent {
            return Err(VaultError::Unauthorized);
        }

        let escrow_key = DataKey::Escrow(task_id.clone());
        let mut record: EscrowRecord = env
            .storage()
            .persistent()
            .get(&escrow_key)
            .ok_or(VaultError::EscrowNotFound)?;
        if record.status != EscrowStatus::Open {
            return Err(VaultError::EscrowNotOpen);
        }

        if !is_owner && env.ledger().timestamp() <= record.deadline_ts {
            return Err(VaultError::DeadlineNotReached);
        }

        record.status = EscrowStatus::Refunded;
        env.storage().persistent().set(&escrow_key, &record);
        env.storage()
            .persistent()
            .extend_ttl(&escrow_key, INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);

        let locked = read_total_locked(&env);
        let new_locked = locked.saturating_sub(record.amount);
        env.storage()
            .instance()
            .set(&DataKey::TotalLocked, &new_locked);

        EscrowRefunded {
            task_id,
            amount: record.amount,
            caller,
        }
        .publish(&env);

        bump_instance(&env);
        Ok(())
    }

    /// Owner emergency kill-switch: freezes the agent immediately and sweeps unlocked balance back to owner.
    pub fn revoke(env: Env) -> Result<i128, VaultError> {
        let mut cfg = read_config(&env)?;
        cfg.owner.require_auth();
        if cfg.revoked {
            return Err(VaultError::VaultRevoked);
        }
        execute_revoke(&env, &mut cfg, false)
    }

    /// Registers a Protocol 30 CAP-0087 FIPS 204 ML-DSA-44 post-quantum public key (1312 bytes)
    /// that can trigger an emergency kill-switch sweep back to the owner.
    pub fn set_pq_guard(env: Env, ml_dsa_44_pubkey: BytesN<1312>) -> Result<(), VaultError> {
        let cfg = read_config(&env)?;
        cfg.owner.require_auth();

        env.storage()
            .instance()
            .set(&DataKey::PqOwnerKey, &ml_dsa_44_pubkey);

        let raw = Bytes::from(ml_dsa_44_pubkey.clone());
        let key_sha256: BytesN<32> = env.crypto().sha256(&raw).into();
        PqGuardConfigured {
            owner: cfg.owner,
            key_sha256,
        }
        .publish(&env);

        bump_instance(&env);
        Ok(())
    }

    /// Post-quantum emergency kill-switch powered by Stellar Protocol 30 CAP-0087 (`ml_dsa_44_verify`).
    /// Callable by any relayer holding a valid FIPS 204 signature from the registered PQ owner key.
    /// Funds are always swept exclusively back to `config.owner`.
    pub fn pq_revoke(env: Env, nonce: u64, signature: BytesN<2420>) -> Result<i128, VaultError> {
        let mut cfg = read_config(&env)?;
        if cfg.revoked {
            return Err(VaultError::VaultRevoked);
        }

        let pk: BytesN<1312> = env
            .storage()
            .instance()
            .get(&DataKey::PqOwnerKey)
            .ok_or(VaultError::PqGuardNotConfigured)?;

        let expected_nonce: u64 = env.storage().instance().get(&DataKey::PqNonce).unwrap_or(0);
        if nonce != expected_nonce {
            return Err(VaultError::InvalidNonce);
        }

        let msg = build_pq_revoke_message(&env, nonce);
        let ctx = Bytes::from_slice(&env, PQ_CONTEXT);

        // Traps/aborts transaction if the FIPS 204 ML-DSA-44 signature is invalid.
        env.crypto().ml_dsa_44_verify(&pk, &msg, &signature, &ctx);

        env.storage()
            .instance()
            .set(&DataKey::PqNonce, &expected_nonce.saturating_add(1));

        execute_revoke(&env, &mut cfg, true)
    }

    /// Owner withdraws unlocked funds without revoking the vault.
    pub fn withdraw_unlocked(env: Env, amount: i128) -> Result<(), VaultError> {
        let cfg = read_config(&env)?;
        cfg.owner.require_auth();
        if amount <= 0 {
            return Err(VaultError::InvalidAmount);
        }

        let client = token_client(&env, &cfg.token);
        let balance = client.balance(&env.current_contract_address());
        let locked = read_total_locked(&env);
        let unlocked = balance.saturating_sub(locked);
        if amount > unlocked {
            return Err(VaultError::InsufficientBalance);
        }

        client.transfer(&env.current_contract_address(), &cfg.owner, &amount);
        bump_instance(&env);
        Ok(())
    }

    /// Owner extends the active lease clock while the vault is not revoked.
    pub fn extend_lease(env: Env, new_lease_end_ts: u64) -> Result<(), VaultError> {
        let mut cfg = read_config(&env)?;
        cfg.owner.require_auth();
        if cfg.revoked {
            return Err(VaultError::VaultRevoked);
        }
        if new_lease_end_ts <= env.ledger().timestamp() || new_lease_end_ts <= cfg.lease_end_ts {
            return Err(VaultError::InvalidPolicy);
        }

        cfg.lease_end_ts = new_lease_end_ts;
        env.storage().instance().set(&DataKey::Config, &cfg);
        PolicyUpdated {
            owner: cfg.owner,
            per_tx_cap: cfg.per_tx_cap,
            daily_cap: cfg.daily_cap,
            lease_end_ts: cfg.lease_end_ts,
        }
        .publish(&env);
        bump_instance(&env);
        Ok(())
    }

    /// Owner updates per-transaction and daily spending caps while the vault is not revoked.
    pub fn update_caps(env: Env, per_tx_cap: i128, daily_cap: i128) -> Result<(), VaultError> {
        let mut cfg = read_config(&env)?;
        cfg.owner.require_auth();
        if cfg.revoked {
            return Err(VaultError::VaultRevoked);
        }
        if per_tx_cap <= 0 || daily_cap < per_tx_cap {
            return Err(VaultError::InvalidPolicy);
        }

        cfg.per_tx_cap = per_tx_cap;
        cfg.daily_cap = daily_cap;
        env.storage().instance().set(&DataKey::Config, &cfg);
        PolicyUpdated {
            owner: cfg.owner,
            per_tx_cap: cfg.per_tx_cap,
            daily_cap: cfg.daily_cap,
            lease_end_ts: cfg.lease_end_ts,
        }
        .publish(&env);
        bump_instance(&env);
        Ok(())
    }

    // ---- Read-only views for autonomous agents & auditors ----

    pub fn get_config(env: Env) -> Result<VaultConfig, VaultError> {
        read_config(&env)
    }

    pub fn get_escrow(env: Env, task_id: BytesN<32>) -> Result<EscrowRecord, VaultError> {
        env.storage()
            .persistent()
            .get(&DataKey::Escrow(task_id))
            .ok_or(VaultError::EscrowNotFound)
    }

    pub fn get_daily_spent(env: Env) -> i128 {
        let day = day_bucket(env.ledger().timestamp());
        env.storage()
            .persistent()
            .get(&DataKey::DailySpend(day))
            .unwrap_or(0)
    }

    pub fn get_remaining_daily(env: Env) -> Result<i128, VaultError> {
        let cfg = read_config(&env)?;
        let spent = Self::get_daily_spent(env);
        Ok(cfg.daily_cap.saturating_sub(spent).max(0))
    }

    pub fn get_balances(env: Env) -> Result<VaultBalances, VaultError> {
        let cfg = read_config(&env)?;
        let total = token_client(&env, &cfg.token).balance(&env.current_contract_address());
        let locked = read_total_locked(&env);
        let unlocked = total.saturating_sub(locked).max(0);
        Ok(VaultBalances {
            total,
            locked,
            unlocked,
        })
    }

    pub fn can_spend(env: Env, amount: i128) -> bool {
        let cfg = match read_config(&env) {
            Ok(c) => c,
            Err(_) => return false,
        };
        if cfg.revoked || amount <= 0 || amount > cfg.per_tx_cap {
            return false;
        }
        let now = env.ledger().timestamp();
        if now > cfg.lease_end_ts {
            return false;
        }
        let spent = Self::get_daily_spent(env.clone());
        let new_spent = match spent.checked_add(amount) {
            Some(v) => v,
            None => return false,
        };
        if new_spent > cfg.daily_cap {
            return false;
        }
        let balance = token_client(&env, &cfg.token).balance(&env.current_contract_address());
        let locked = read_total_locked(&env);
        balance.saturating_sub(locked) >= amount
    }

    /// Returns the cumulative monotonic count of created escrows.
    /// Does not decrement when escrows are released or refunded.
    pub fn get_escrow_count(env: Env) -> u64 {
        env.storage()
            .instance()
            .get(&DataKey::EscrowCount)
            .unwrap_or(0)
    }

    pub fn get_pq_nonce(env: Env) -> u64 {
        env.storage().instance().get(&DataKey::PqNonce).unwrap_or(0)
    }

    pub fn has_pq_guard(env: Env) -> bool {
        env.storage().instance().has(&DataKey::PqOwnerKey)
    }

    pub fn get_pq_revoke_message(env: Env, nonce: u64) -> Bytes {
        build_pq_revoke_message(&env, nonce)
    }
}

#[cfg(test)]
mod test;

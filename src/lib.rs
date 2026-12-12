#![no_std]

mod errors;
mod types;

#[cfg(test)]
mod test;

use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    contract, contractimpl,
    crypto::Hash,
    Bytes, BytesN, Env, Vec,
};

pub use errors::PassError;
pub use types::{DataKey, PasskeySignature, Signer};

const INSTANCE_TTL_THRESHOLD: u32 = 17_280;
const INSTANCE_TTL_EXTEND: u32 = 518_400;
const PERSISTENT_TTL_THRESHOLD: u32 = 17_280;
const PERSISTENT_TTL_EXTEND: u32 = 518_400;

#[contract]
pub struct SoroPassAccount;

#[contractimpl]
impl SoroPassAccount {
    /// One-time initialization with the root WebAuthn secp256r1 passkey.
    pub fn initialize(
        env: Env,
        owner_key_id: Bytes,
        owner_pubkey: BytesN<65>,
    ) -> Result<(), PassError> {
        if env.storage().instance().has(&DataKey::Initialized) {
            return Err(PassError::AlreadyInitialized);
        }

        let owner = Signer {
            pubkey: owner_pubkey,
            is_owner: true,
            expires_at: 0,
            active: true,
        };

        let key = DataKey::Signer(owner_key_id);
        env.storage().persistent().set(&key, &owner);
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_TTL_THRESHOLD, PERSISTENT_TTL_EXTEND);

        env.storage().instance().set(&DataKey::Initialized, &true);
        env.storage().instance().set(&DataKey::SignerCount, &1u32);
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND);
        Ok(())
    }

    /// Add a secondary passkey or time-bounded session key (authorized by the account itself).
    pub fn add_signer(
        env: Env,
        key_id: Bytes,
        pubkey: BytesN<65>,
        expires_at: u64,
    ) -> Result<(), PassError> {
        Self::require_initialized(&env)?;
        env.current_contract_address().require_auth();

        if expires_at != 0 && expires_at <= env.ledger().timestamp() {
            return Err(PassError::InvalidSessionConfig);
        }

        let key = DataKey::Signer(key_id);
        let is_new = !env.storage().persistent().has(&key);

        let signer = Signer {
            pubkey,
            is_owner: false,
            expires_at,
            active: true,
        };
        env.storage().persistent().set(&key, &signer);
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_TTL_THRESHOLD, PERSISTENT_TTL_EXTEND);

        if is_new {
            let count: u32 = env
                .storage()
                .instance()
                .get(&DataKey::SignerCount)
                .unwrap_or(0u32);
            let next_count = count.checked_add(1).ok_or(PassError::Overflow)?;
            env.storage()
                .instance()
                .set(&DataKey::SignerCount, &next_count);
            env.storage()
                .instance()
                .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND);
        }

        Ok(())
    }

    /// Revoke an active passkey or session key.
    pub fn revoke_signer(env: Env, key_id: Bytes) -> Result<(), PassError> {
        Self::require_initialized(&env)?;
        env.current_contract_address().require_auth();

        let key = DataKey::Signer(key_id);
        let mut signer: Signer = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(PassError::SignerNotFound)?;

        signer.active = false;
        env.storage().persistent().set(&key, &signer);
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_TTL_THRESHOLD, PERSISTENT_TTL_EXTEND);
        Ok(())
    }

    /// Read a registered signer's metadata.
    pub fn get_signer(env: Env, key_id: Bytes) -> Result<Signer, PassError> {
        Self::require_initialized(&env)?;
        let key = DataKey::Signer(key_id);
        let signer: Signer = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(PassError::SignerNotFound)?;
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_TTL_THRESHOLD, PERSISTENT_TTL_EXTEND);
        Ok(signer)
    }

    fn require_initialized(env: &Env) -> Result<(), PassError> {
        if !env.storage().instance().has(&DataKey::Initialized) {
            return Err(PassError::NotInitialized);
        }
        Ok(())
    }
}

#[contractimpl]
impl CustomAccountInterface for SoroPassAccount {
    type Signature = Vec<PasskeySignature>;
    type Error = PassError;

    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        signatures: Vec<PasskeySignature>,
        _auth_contexts: Vec<Context>,
    ) -> Result<(), PassError> {
        Self::require_initialized(&env)?;
        let sig = signatures.get(0).ok_or(PassError::MissingSignature)?;

        let key = DataKey::Signer(sig.key_id.clone());
        let signer: Signer = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(PassError::SignerNotFound)?;
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_TTL_THRESHOLD, PERSISTENT_TTL_EXTEND);

        if !signer.active {
            return Err(PassError::SignerRevoked);
        }
        if signer.expires_at != 0 && env.ledger().timestamp() >= signer.expires_at {
            return Err(PassError::SignerExpired);
        }

        // Native Soroban P-256 (secp256r1) verification over the 32-byte payload hash.
        env.crypto()
            .secp256r1_verify(&signer.pubkey, &signature_payload, &sig.signature);

        Ok(())
    }
}

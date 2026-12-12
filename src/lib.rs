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

const BASE64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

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

    fn verify_webauthn_challenge(
        client_data_json: &Bytes,
        payload_hash: &[u8; 32],
    ) -> Result<(), PassError> {
        // Encode 32-byte payload hash as 43-char unpadded base64url
        let mut b64 = [0u8; 43];
        let mut out_idx = 0usize;
        let mut i = 0usize;
        while i < 30 {
            let b0 = payload_hash[i] as usize;
            let b1 = payload_hash[i + 1] as usize;
            let b2 = payload_hash[i + 2] as usize;
            b64[out_idx] = BASE64URL_ALPHABET[b0 >> 2];
            b64[out_idx + 1] = BASE64URL_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)];
            b64[out_idx + 2] = BASE64URL_ALPHABET[((b1 & 0x0f) << 2) | (b2 >> 6)];
            b64[out_idx + 3] = BASE64URL_ALPHABET[b2 & 0x3f];
            i += 3;
            out_idx += 4;
        }
        // Remaining 2 bytes -> 3 base64url chars
        let b30 = payload_hash[30] as usize;
        let b31 = payload_hash[31] as usize;
        b64[40] = BASE64URL_ALPHABET[b30 >> 2];
        b64[41] = BASE64URL_ALPHABET[((b30 & 0x03) << 4) | (b31 >> 4)];
        b64[42] = BASE64URL_ALPHABET[(b31 & 0x0f) << 2];

        // Build `"challenge":"<43 chars>"` needle (13 + 43 + 1 = 57 bytes)
        let prefix = b"\"challenge\":\"";
        let mut needle = [0u8; 57];
        needle[..13].copy_from_slice(prefix);
        needle[13..56].copy_from_slice(&b64);
        needle[56] = b'"';

        let len = client_data_json.len() as usize;
        if len < needle.len() || len > 1024 {
            return Err(PassError::InvalidSignature);
        }

        let mut buf = [0u8; 1024];
        client_data_json.copy_into_slice(&mut buf[..len]);

        let mut found = false;
        let max_start = len - needle.len();
        for start in 0..=max_start {
            if &buf[start..start + needle.len()] == &needle {
                found = true;
                break;
            }
        }
        if !found {
            return Err(PassError::InvalidSignature);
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

        if sig.client_data_json.is_empty() {
            // Raw P-256 session-key signature over the 32-byte payload hash.
            env.crypto()
                .secp256r1_verify(&signer.pubkey, &signature_payload, &sig.signature);
        } else {
            // Full WebAuthn assertion: verify challenge in clientDataJSON, then
            // verify P-256 signature over sha256(authenticatorData || sha256(clientDataJSON)).
            let payload_arr = signature_payload.to_array();
            Self::verify_webauthn_challenge(&sig.client_data_json, &payload_arr)?;

            let client_hash = env.crypto().sha256(&sig.client_data_json);
            let mut msg = sig.authenticator_data.clone();
            msg.extend_from_array(&client_hash.to_array());
            let msg_hash = env.crypto().sha256(&msg);

            env.crypto()
                .secp256r1_verify(&signer.pubkey, &msg_hash, &sig.signature);
        }

        Ok(())
    }
}

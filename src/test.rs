#![cfg(test)]

use super::*;
use p256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
use soroban_sdk::{auth::Context, testutils::Ledger, vec, Bytes, BytesN, Env};

fn generate_p256_keypair(env: &Env, seed: [u8; 32]) -> (SigningKey, BytesN<65>) {
    let signing_key = SigningKey::from_bytes(&seed.into()).unwrap();
    let verifying_key = signing_key.verifying_key();
    let encoded = verifying_key.to_encoded_point(false);
    let pubkey_bytes: [u8; 65] = encoded.as_bytes().try_into().unwrap();
    (signing_key, BytesN::from_array(env, &pubkey_bytes))
}

fn sign_prehash(env: &Env, signing_key: &SigningKey, payload: &[u8; 32]) -> BytesN<64> {
    let sig: Signature = signing_key.sign_prehash(payload).unwrap();
    let sig = sig.normalize_s().unwrap_or(sig);
    let mut raw = [0u8; 64];
    raw.copy_from_slice(&sig.to_bytes());
    BytesN::from_array(env, &raw)
}

#[test]
fn initialize_rejects_second_call() {
    let env = Env::default();
    let contract_id = env.register(SoroPassAccount, ());
    let client = SoroPassAccountClient::new(&env, &contract_id);

    let (_, pubkey) = generate_p256_keypair(&env, [1u8; 32]);
    let key_id = Bytes::from_slice(&env, b"owner-passkey");
    client.initialize(&key_id, &pubkey);

    assert_eq!(
        client.try_initialize(&key_id, &pubkey),
        Err(Ok(PassError::AlreadyInitialized))
    );
}

#[test]
fn check_auth_verifies_p256_passkey_signature() {
    let env = Env::default();
    env.ledger().set_timestamp(1_000);
    let contract_id = env.register(SoroPassAccount, ());
    let client = SoroPassAccountClient::new(&env, &contract_id);

    let (sk, pubkey) = generate_p256_keypair(&env, [7u8; 32]);
    let key_id = Bytes::from_slice(&env, b"faceid-1");
    client.initialize(&key_id, &pubkey);

    let payload_bytes = [42u8; 32];
    let sig = sign_prehash(&env, &sk, &payload_bytes);
    let sigs = vec![
        &env,
        PasskeySignature {
            key_id: key_id.clone(),
            signature: sig,
            authenticator_data: Bytes::new(&env),
            client_data_json: Bytes::new(&env),
        },
    ];
    let contexts: Vec<Context> = Vec::new(&env);

    let payload_hash = BytesN::from_array(&env, &payload_bytes);
    env.try_invoke_contract_check_auth::<PassError>(
        &contract_id,
        &payload_hash,
        sigs.into(),
        &contexts,
    )
    .unwrap();
}

#[test]
fn check_auth_verifies_webauthn_assertion_with_client_data() {
    let env = Env::default();
    env.ledger().set_timestamp(1_000);
    let contract_id = env.register(SoroPassAccount, ());
    let client = SoroPassAccountClient::new(&env, &contract_id);

    let (sk, pubkey) = generate_p256_keypair(&env, [11u8; 32]);
    let key_id = Bytes::from_slice(&env, b"touchid-web");
    client.initialize(&key_id, &pubkey);

    // 32 zero bytes -> base64url = 43 'A's
    let payload_bytes = [0u8; 32];
    let auth_data = Bytes::from_slice(&env, &[0x11u8; 37]);
    let client_json = Bytes::from_slice(
        &env,
        br#"{"type":"webauthn.get","challenge":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","origin":"http://localhost:5174"}"#,
    );

    let client_hash = env.crypto().sha256(&client_json);
    let mut msg = auth_data.clone();
    msg.extend_from_array(&client_hash.to_array());
    let msg_hash = env.crypto().sha256(&msg);

    let sig = sign_prehash(&env, &sk, &msg_hash.to_array());
    let sigs = vec![
        &env,
        PasskeySignature {
            key_id,
            signature: sig,
            authenticator_data: auth_data,
            client_data_json: client_json,
        },
    ];
    let contexts: Vec<Context> = Vec::new(&env);

    let payload_hash = BytesN::from_array(&env, &payload_bytes);
    env.try_invoke_contract_check_auth::<PassError>(
        &contract_id,
        &payload_hash,
        sigs.into(),
        &contexts,
    )
    .unwrap();
}

#[test]
fn session_key_expires_and_can_be_revoked() {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().set_timestamp(1_000);

    let contract_id = env.register(SoroPassAccount, ());
    let client = SoroPassAccountClient::new(&env, &contract_id);

    let (_, owner_pub) = generate_p256_keypair(&env, [1u8; 32]);
    client.initialize(&Bytes::from_slice(&env, b"owner"), &owner_pub);

    let (sess_sk, sess_pub) = generate_p256_keypair(&env, [9u8; 32]);
    let sess_id = Bytes::from_slice(&env, b"session-1");
    client.add_signer(&sess_id, &sess_pub, &2_000);

    let payload_bytes = [99u8; 32];
    let sig = sign_prehash(&env, &sess_sk, &payload_bytes);
    let sigs = vec![
        &env,
        PasskeySignature {
            key_id: sess_id.clone(),
            signature: sig.clone(),
            authenticator_data: Bytes::new(&env),
            client_data_json: Bytes::new(&env),
        },
    ];
    let contexts: Vec<Context> = Vec::new(&env);

    let payload_hash = BytesN::from_array(&env, &payload_bytes);
    env.try_invoke_contract_check_auth::<PassError>(
        &contract_id,
        &payload_hash,
        sigs.clone().into(),
        &contexts,
    )
    .unwrap();

    // Expired after timestamp 2_000
    env.ledger().set_timestamp(2_500);
    let expired_res = env.try_invoke_contract_check_auth::<PassError>(
        &contract_id,
        &payload_hash,
        sigs.clone().into(),
        &contexts,
    );
    assert!(expired_res.is_err());

    // Revoking marks signer inactive
    client.revoke_signer(&sess_id);
    let signer = client.get_signer(&sess_id);
    assert!(!signer.active);
}

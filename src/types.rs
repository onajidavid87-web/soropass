use soroban_sdk::{contracttype, Bytes, BytesN};

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    Initialized,
    Signer(Bytes),
    SignerCount,
}

#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum MilestoneStatus {
    Unused = 0,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Signer {
    pub pubkey: BytesN<65>,
    pub is_owner: bool,
    pub expires_at: u64,
    pub active: bool,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PasskeySignature {
    pub key_id: Bytes,
    pub signature: BytesN<64>,
    /// Empty for raw P-256 session keys; populated for WebAuthn browser assertions.
    pub authenticator_data: Bytes,
    /// Empty for raw P-256 session keys; populated for WebAuthn browser assertions.
    pub client_data_json: Bytes,
}

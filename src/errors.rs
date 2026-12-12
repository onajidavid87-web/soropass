use soroban_sdk::contracterror;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum PassError {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    SignerNotFound = 3,
    SignerRevoked = 4,
    SignerExpired = 5,
    MissingSignature = 6,
    InvalidSignature = 7,
    InvalidSessionConfig = 8,
    Overflow = 9,
}

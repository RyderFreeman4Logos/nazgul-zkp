//! Error types shared across the Nazgul-ZKP crate.

use thiserror::Error;

/// Errors that can surface while creating or verifying BLSAG signatures.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SignatureError {
    #[error("signer public key was not found in the ring")]
    SignerNotFound,
    #[error("invalid secret key bytes")]
    InvalidSecretKey,
    #[cfg(feature = "halo2_proofs")]
    #[error("halo2 proof error: {0}")]
    Halo2(String),
}

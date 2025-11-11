//! Error types shared across the Nazgul-ZKP crate.

use thiserror::Error;

/// Errors that can surface while creating or verifying BLSAG signatures.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SignatureError {
    #[error("signer public key was not found in the ring")]
    SignerNotFound,
    #[error("invalid secret key bytes")]
    InvalidSecretKey,
    #[cfg(feature = "halo2")]
    #[error("halo2 proof error: {0}")]
    Halo2(String),
}

/// Errors emitted by the Halo2-based ring signature API.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ZkRingError {
    #[error("the halo2 feature is required for this operation")]
    FeatureDisabled,
    #[error("{0} functionality has not been implemented yet")]
    Unimplemented(&'static str),
    #[error("invalid ring input: {0}")]
    InvalidInput(&'static str),
    #[error("encoding error: {0}")]
    Encoding(&'static str),
    #[cfg(feature = "halo2")]
    #[error("halo2 error: {0}")]
    Halo2(String),
}

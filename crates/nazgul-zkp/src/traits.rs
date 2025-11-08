//! Trait definitions that mirror the upstream Nazgul API surface while keeping
//! Halo2-specific internals encapsulated.

use crate::{
    error::SignatureError,
    ring::{PrecomputedRingData, Ring},
};
use curve25519_dalek::ristretto::RistrettoPoint;
use rand_core::{CryptoRng, RngCore};
use sha3::digest::{Digest, generic_array::typenum::U64};
use std::string::String;

/// Strategy for deriving key images from a secret input.
pub trait KeyImageGen<Secret> {
    fn generate_key_image<Hash>(secret: &Secret) -> RistrettoPoint
    where
        Hash: Digest<OutputSize = U64> + Clone + Default;
}

/// Signing interface that accepts borrowed ring data and returns a concrete
/// signature type.
pub trait SignRef<Secret>: Sized {
    fn sign<Hash, CSPRNG>(
        secret: Secret,
        ring: &Ring,
        precomputed_data: Option<&PrecomputedRingData>,
        message: &[u8],
    ) -> Result<Self, SignatureError>
    where
        Hash: Digest<OutputSize = U64> + Clone + Default,
        CSPRNG: CryptoRng + RngCore + Default;
}

/// Verification interface that takes the signature by reference.
pub trait VerifyRef {
    fn verify<Hash>(
        signature: &Self,
        ring: &Ring,
        precomputed_data: Option<&PrecomputedRingData>,
        message: &[u8],
    ) -> bool
    where
        Hash: Digest<OutputSize = U64> + Clone + Default;
}

/// Linkability detection interface.
pub trait LinkRef {
    fn link(signature_1: &Self, signature_2: &Self) -> bool;
}

/// Trait for computing public keys from secret material.
pub trait PublicKeyComputable {
    fn compute_pubkey(&self) -> RistrettoPoint;
}

/// Trait for converting types to/from byte and Base58 representations.
pub trait LocalByteConvertible: Sized {
    type Error;

    fn to_bytes(&self) -> [u8; 32];
    fn from_bytes(bytes: &[u8]) -> Result<Self, Self::Error>;
    fn to_base58(&self) -> String;
    fn from_base58(input: &str) -> Result<Self, Self::Error>;
}

/// Trait for derivable objects (e.g., non-hardened child key derivation).
pub trait Derivable: Sized {
    fn derive_child<Hash>(&self, derivation_data: &[u8]) -> Self
    where
        Hash: Digest<OutputSize = U64> + Clone + Default;
}

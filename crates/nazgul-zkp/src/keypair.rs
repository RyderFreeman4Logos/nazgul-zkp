//! Key material helpers compatible with the upstream Nazgul API surface.

use crate::traits::{Derivable, LocalByteConvertible, PublicKeyComputable};
use curve25519_dalek::{
    constants::RISTRETTO_BASEPOINT_TABLE, ristretto::RistrettoPoint, scalar::Scalar,
};
use rand_core::{CryptoRng, RngCore};
use sha3::digest::{Digest, generic_array::typenum::U64};
use std::fmt;

fn random_scalar<R: RngCore + CryptoRng>(rng: &mut R) -> Scalar {
    let mut wide = [0u8; 64];
    rng.fill_bytes(&mut wide);
    Scalar::from_bytes_mod_order_wide(&wide)
}

/// Keypair composed of a secret scalar and its corresponding public point.
#[derive(Clone, PartialEq, Eq)]
pub struct KeyPair {
    secret: Scalar,
    public: RistrettoPoint,
}

impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyPair")
            .field("public", &self.public)
            .field("secret", &"<REDACTED>")
            .finish()
    }
}

impl KeyPair {
    /// Creates a keypair from a raw scalar, computing the public point eagerly.
    pub fn new(secret: Scalar) -> Self {
        let public = secret.compute_pubkey();
        Self { secret, public }
    }

    /// Generates a fresh keypair using the caller-supplied CSPRNG.
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let secret = random_scalar(rng);
        Self::new(secret)
    }

    /// Returns the public key reference.
    pub fn public(&self) -> &RistrettoPoint {
        &self.public
    }

    /// Returns the secret scalar reference.
    pub fn secret(&self) -> &Scalar {
        &self.secret
    }

    /// Consumes the keypair, returning owned secret and public values.
    pub fn into_keys(self) -> (Scalar, RistrettoPoint) {
        (self.secret, self.public)
    }
}

impl PublicKeyComputable for Scalar {
    fn compute_pubkey(&self) -> RistrettoPoint {
        self * RISTRETTO_BASEPOINT_TABLE
    }
}

impl LocalByteConvertible for KeyPair {
    type Error = crate::error::SignatureError;

    fn to_bytes(&self) -> [u8; 32] {
        self.secret.to_bytes()
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, Self::Error> {
        if bytes.len() != 32 {
            return Err(crate::error::SignatureError::InvalidSecretKey);
        }
        let mut buf = [0u8; 32];
        buf.copy_from_slice(bytes);
        let secret = Scalar::from_canonical_bytes(buf)
            .into_option()
            .ok_or(crate::error::SignatureError::InvalidSecretKey)?;
        Ok(Self::new(secret))
    }

    fn to_base58(&self) -> String {
        bs58::encode(self.secret.to_bytes()).into_string()
    }

    fn from_base58(input: &str) -> Result<Self, Self::Error> {
        let decoded = bs58::decode(input)
            .into_vec()
            .map_err(|_| crate::error::SignatureError::InvalidSecretKey)?;
        Self::from_bytes(&decoded)
    }
}

impl Derivable for KeyPair {
    fn derive_child<Hash>(&self, derivation_data: &[u8]) -> Self
    where
        Hash: Digest<OutputSize = U64> + Clone + Default,
    {
        let mut hasher = Hash::default();
        hasher.update(self.public.compress().as_bytes());
        hasher.update(derivation_data);
        let digest = hasher.finalize();
        let mut wide = [0u8; 64];
        wide.copy_from_slice(&digest);
        let tweak = Scalar::from_bytes_mod_order_wide(&wide);
        let child_secret = self.secret + tweak;
        Self::new(child_secret)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;
    use sha3::Sha3_512;

    #[test]
    fn keypair_roundtrip_bytes() {
        let mut rng = OsRng;
        let keypair = KeyPair::generate(&mut rng);
        let serialized = keypair.to_bytes();
        let recovered = KeyPair::from_bytes(&serialized).expect("valid secret");
        assert_eq!(keypair, recovered);
    }

    #[test]
    fn keypair_roundtrip_base58() {
        let mut rng = OsRng;
        let keypair = KeyPair::generate(&mut rng);
        let encoded = keypair.to_base58();
        let decoded = KeyPair::from_base58(&encoded).expect("valid encoding");
        assert_eq!(keypair, decoded);
    }

    #[test]
    fn keypair_derivation_is_deterministic() {
        let mut rng = OsRng;
        let keypair = KeyPair::generate(&mut rng);
        let child_a = keypair.derive_child::<Sha3_512>(b"path");
        let child_b = keypair.derive_child::<Sha3_512>(b"path");
        assert_eq!(child_a, child_b);
    }
}

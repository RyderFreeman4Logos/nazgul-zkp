//! Deterministic helpers to derive Pallas signing keys from application seeds
//! or existing Ristretto secrets. This simplifies migrating from classic
//! bLSAG (Ristretto) to the Halo2 ZK ring signature (Pallas) by deriving a
//! parallel key in the ZK-friendly curve group.
//!
//! Security note:
//! - There is no canonical, algebraic mapping from Ristretto to Pallas. The
//!   functions below use hash-based derivation to sample a Pallas scalar from
//!   input material. This approach is common for wallet-style derivations but
//!   should be communicated to users: it yields a new key bound to the same
//!   seed/secret, not a mathematical conversion.

#[cfg(feature = "halo2")]
use sha3::{Digest, Sha3_512};

#[cfg(feature = "halo2")]
use pasta_curves::{group::ff::Field as _, pallas};
#[cfg(feature = "halo2")]
use rand_chacha::ChaCha20Rng;
#[cfg(feature = "halo2")]
use rand_core::SeedableRng;

#[cfg(feature = "halo2")]
use super::types::SigningKey;

/// Derives a Pallas `SigningKey` deterministically from a 32-byte seed.
///
/// The construction feeds the seed into ChaCha20Rng and samples a random
/// Pallas scalar. This mirrors other places in the code where field elements
/// are derived from 32-byte seeds.
#[cfg(feature = "halo2")]
pub fn pallas_from_seed(seed32: [u8; 32]) -> SigningKey {
    let mut rng = ChaCha20Rng::from_seed(seed32);
    let sk = pallas::Scalar::random(&mut rng);
    SigningKey::from_scalar(sk)
}

/// Derives a Pallas `SigningKey` from a Ristretto secret scalar and an
/// optional domain separator. The mapping is hash-based and deterministic.
#[cfg(feature = "halo2")]
pub fn pallas_from_ristretto_secret(
    ristretto_secret_bytes: [u8; 32],
    domain: Option<&[u8]>,
) -> SigningKey {
    let mut hasher = Sha3_512::new();
    hasher.update(ristretto_secret_bytes);
    if let Some(d) = domain {
        hasher.update(d);
    }
    // 64-byte digest → 32-byte seed (xor-fold halves)
    let wide = hasher.finalize();
    let mut seed = [0u8; 32];
    for i in 0..32 {
        seed[i] = wide[i] ^ wide[i + 32];
    }
    pallas_from_seed(seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(feature = "halo2")]
    fn seed_derivation_is_deterministic() {
        let seed = [7u8; 32];
        let a = pallas_from_seed(seed);
        let b = pallas_from_seed(seed);
        assert_eq!(a.as_bytes(), b.as_bytes());
    }

    #[test]
    #[cfg(feature = "halo2")]
    fn ristretto_migration_differs_across_domains() {
        let r = [42u8; 32];
        let a = pallas_from_ristretto_secret(r, Some(b"ZK-MIGRATE-A"));
        let b = pallas_from_ristretto_secret(r, Some(b"ZK-MIGRATE-B"));
        assert_ne!(a.as_bytes(), b.as_bytes());
    }
}

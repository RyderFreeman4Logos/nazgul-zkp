//! Halo2-IPA backed BLSAG placeholder that mimics Nazgul's API.

use crate::{
    error::SignatureError,
    ring::{PrecomputedRingData, Ring},
    traits::{LinkRef, SignRef, VerifyRef},
};
use curve25519_dalek::{
    constants::RISTRETTO_BASEPOINT_TABLE, ristretto::RistrettoPoint, scalar::Scalar,
};
use rand_core::{CryptoRng, RngCore};
use sha3::digest::{Digest, generic_array::typenum::U64};

#[cfg(feature = "halo2_proofs")]
use crate::halo2;
#[cfg(feature = "halo2_proofs")]
use halo2_proofs::pasta::Fp as HaloScalar;

fn hash_digest_to_point(digest: &[u8]) -> RistrettoPoint {
    let mut uniform = [0u8; 64];
    if digest.len() >= 64 {
        uniform.copy_from_slice(&digest[..64]);
    } else {
        uniform[..digest.len()].copy_from_slice(digest);
    }
    RistrettoPoint::from_uniform_bytes(&uniform)
}

#[cfg(feature = "halo2_proofs")]
fn digest_to_fr(bytes: &[u8]) -> HaloScalar {
    let mut limbs = [0u64; 4];
    for (i, limb) in limbs.iter_mut().enumerate() {
        let start = i * 8;
        let mut chunk = [0u8; 8];
        let end = (start + 8).min(bytes.len());
        chunk[..(end - start)].copy_from_slice(&bytes[start..end]);
        *limb = u64::from_le_bytes(chunk);
    }
    HaloScalar::from_raw(limbs)
}

/// Placeholder signature object; will be replaced by Halo2 proof artifacts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BLSAG {
    pub(crate) key_image: RistrettoPoint,
    pub(crate) link_tag: RistrettoPoint,
    #[cfg(feature = "halo2_proofs")]
    pub(crate) halo2_proof: halo2::Proof,
}

impl BLSAG {
    fn ensure_signer_in_ring(
        secret_pubkey: &RistrettoPoint,
        ring: &Ring,
    ) -> Result<(), SignatureError> {
        if ring.members().iter().any(|pk| pk == secret_pubkey) {
            Ok(())
        } else {
            Err(SignatureError::SignerNotFound)
        }
    }
}

impl SignRef<Scalar> for BLSAG {
    fn sign<Hash, CSPRNG>(
        secret: Scalar,
        ring: &Ring,
        _precomputed_data: Option<&PrecomputedRingData>,
        message: &[u8],
    ) -> Result<Self, SignatureError>
    where
        Hash: Digest<OutputSize = U64> + Clone + Default,
        CSPRNG: CryptoRng + RngCore + Default,
    {
        let public_key = &secret * RISTRETTO_BASEPOINT_TABLE;
        Self::ensure_signer_in_ring(&public_key, ring)?;

        let digest = Hash::default().chain_update(message).finalize();
        let digest_bytes = digest.as_ref();
        let link_tag = hash_digest_to_point(digest_bytes);

        #[cfg(feature = "halo2_proofs")]
        let halo2_proof =
            halo2::prove_link_tag(digest_to_fr(digest_bytes), digest_to_fr(digest_bytes))
                .map_err(|err| SignatureError::Halo2(err.to_string()))?;

        Ok(Self {
            key_image: public_key,
            link_tag,
            #[cfg(feature = "halo2_proofs")]
            halo2_proof,
        })
    }
}

impl VerifyRef for BLSAG {
    fn verify<Hash>(
        signature: &Self,
        ring: &Ring,
        _precomputed_data: Option<&PrecomputedRingData>,
        message: &[u8],
    ) -> bool
    where
        Hash: Digest<OutputSize = U64> + Clone + Default,
    {
        let digest = Hash::default().chain_update(message).finalize();
        let digest_bytes = digest.as_ref();
        let recomputed_link = hash_digest_to_point(digest_bytes);
        if signature.link_tag != recomputed_link || !ring.members().contains(&signature.key_image) {
            return false;
        }

        #[cfg(feature = "halo2_proofs")]
        {
            if halo2::verify_link_tag(
                digest_to_fr(digest_bytes),
                digest_to_fr(digest_bytes),
                &signature.halo2_proof,
            )
            .is_err()
            {
                return false;
            }
        }

        true
    }
}

impl LinkRef for BLSAG {
    fn link(signature_1: &Self, signature_2: &Self) -> bool {
        signature_1.key_image == signature_2.key_image
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use curve25519_dalek::ristretto::RistrettoPoint;
    use rand::rngs::OsRng;
    use rand_core::{CryptoRng, RngCore};
    use sha3::Sha3_512;

    fn random_scalar<R: RngCore + CryptoRng>(rng: &mut R) -> Scalar {
        let mut wide = [0u8; 64];
        rng.fill_bytes(&mut wide);
        Scalar::from_bytes_mod_order_wide(&wide)
    }

    fn random_point<R: RngCore + CryptoRng>(rng: &mut R) -> RistrettoPoint {
        let mut uniform = [0u8; 64];
        rng.fill_bytes(&mut uniform);
        RistrettoPoint::from_uniform_bytes(&uniform)
    }

    fn random_ring(size: usize) -> Ring {
        let mut csprng = OsRng;
        let members: Vec<RistrettoPoint> = (0..size).map(|_| random_point(&mut csprng)).collect();
        Ring::new(members)
    }

    #[test]
    fn signer_must_belong_to_ring() {
        let ring = random_ring(5);
        let signer = random_scalar(&mut OsRng);
        let result = BLSAG::sign::<Sha3_512, OsRng>(signer, &ring, None, b"msg");
        assert!(matches!(result, Err(SignatureError::SignerNotFound)));
    }
}

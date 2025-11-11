//! Compatibility adapter that exposes a drop-in interface for the classic
//! Nazgul bLSAG (Ristretto) while internally using the Halo2-based ZK ring
//! signature over Pallas. This allows upstream projects to migrate with
//! minimal surface changes.
//!
//! Design:
//! - The adapter deterministically maps each Ristretto public key to a Pallas
//!   public key using a hash-based derivation (see `migration` helpers).
//! - The signer Ristretto secret is mapped to a Pallas signing key using the
//!   same approach and a fixed domain separator.
//! - A fixed domain tag is used by default to define the linkability scope.

use crate::traits::{LinkRef, SignRef, VerifyRef};
use crate::{error::SignatureError, ring::Ring};
use curve25519_dalek::{constants::RISTRETTO_BASEPOINT_TABLE, scalar::Scalar};
use sha3::digest::{Digest, generic_array::typenum::U64};

#[cfg(feature = "halo2")]
use super::{
    api::{self as zk_api, PreparedMembership},
    migration,
    types::{DomainTag, PublicKey, SigningKey},
};

/// Adapter signature type that carries the inner ZK signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZkBLSAGCompat {
    #[cfg(feature = "halo2")]
    pub(crate) inner: crate::ZkRingSignature,
}

impl ZkBLSAGCompat {
    #[cfg(feature = "halo2")]
    fn domain() -> DomainTag {
        DomainTag::new(*b"N2P-COMPAT------")
    }

    #[cfg(feature = "halo2")]
    fn map_ring(ring: &Ring) -> Vec<PublicKey> {
        ring.members()
            .iter()
            .map(|p| {
                let bytes = p.compress().to_bytes();
                // Derive a Pallas pk deterministically from Ristretto pk bytes.
                let sk = migration::pallas_from_ristretto_secret(bytes, Some(b"N2P-COMPAT-PK"));
                sk.derive_public_key().expect("derived pallas pk")
            })
            .collect()
    }
}

impl SignRef<Scalar> for ZkBLSAGCompat {
    fn sign<Hash, CSPRNG>(
        secret: Scalar,
        ring: &Ring,
        _precomputed_data: Option<&crate::ring::PrecomputedRingData>,
        message: &[u8],
    ) -> Result<Self, SignatureError>
    where
        Hash: Digest<OutputSize = U64> + Clone + Default,
        CSPRNG: rand_core::CryptoRng + rand_core::RngCore + Default,
    {
        #[cfg(not(feature = "halo2"))]
        {
            let _ = (secret, ring, message);
            return Err(SignatureError::Halo2("halo2 feature disabled".into()));
        }

        #[cfg(feature = "halo2")]
        {
            let signer_pub_ristretto = &secret * RISTRETTO_BASEPOINT_TABLE;
            // Determine signer's index in the provided ring by Ristretto pk.
            let index = ring
                .members()
                .iter()
                .position(|p| *p == signer_pub_ristretto)
                .ok_or(SignatureError::SignerNotFound)?;

            let pallas_sk: SigningKey =
                migration::pallas_from_ristretto_secret(secret.to_bytes(), Some(b"N2P-COMPAT"));
            let mapped_members = Self::map_ring(ring);

            // Precompute membership for the mapped ring.
            let prepared: PreparedMembership =
                zk_api::ring_membership_prepare(&mapped_members, index)
                    .map_err(|e| SignatureError::Halo2(e.to_string()))?;

            let sig = zk_api::ring_sign_with_prepared(
                zk_api::RingSigner::new(pallas_sk, &mapped_members, message)
                    .with_member_index(index)
                    .with_domain(Self::domain()),
                &prepared,
            )
            .map_err(|e| SignatureError::Halo2(e.to_string()))?;

            Ok(Self { inner: sig })
        }
    }
}

impl VerifyRef for ZkBLSAGCompat {
    fn verify<Hash>(
        signature: &Self,
        ring: &Ring,
        _precomputed_data: Option<&crate::ring::PrecomputedRingData>,
        message: &[u8],
    ) -> bool
    where
        Hash: Digest<OutputSize = U64> + Clone + Default,
    {
        #[cfg(not(feature = "halo2"))]
        {
            let _ = (signature, ring, message);
            return false;
        }

        #[cfg(feature = "halo2")]
        {
            // Ensure the provided ring maps to the same root to preserve legacy API semantics.
            let mapped_members = Self::map_ring(ring);
            if let Ok(root) = zk_api::ring_commit(&mapped_members) {
                if root != signature.inner.ring_root {
                    return false;
                }
            } else {
                return false;
            }
            zk_api::ring_verify(&signature.inner, message).is_ok()
        }
    }
}

impl LinkRef for ZkBLSAGCompat {
    fn link(signature_1: &Self, signature_2: &Self) -> bool {
        #[cfg(not(feature = "halo2"))]
        {
            let _ = (signature_1, signature_2);
            return false;
        }
        #[cfg(feature = "halo2")]
        {
            zk_api::ring_link(&signature_1.inner, &signature_2.inner)
        }
    }
}

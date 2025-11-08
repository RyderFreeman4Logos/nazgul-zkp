//! Ring structure mirroring the upstream Nazgul semantics while remaining
//! agnostic of the Halo2 implementation details.

use curve25519_dalek::ristretto::RistrettoPoint;
use sha3::digest::{Digest, generic_array::typenum::U64};

fn hash_to_point<Hash>(input: &[u8]) -> RistrettoPoint
where
    Hash: Digest<OutputSize = U64> + Clone + Default,
{
    let digest = Hash::default().chain_update(input).finalize();
    let mut uniform = [0u8; 64];
    uniform.copy_from_slice(&digest);
    RistrettoPoint::from_uniform_bytes(&uniform)
}

/// Cached data derived from a ring to accelerate signing and verification.
#[derive(Clone, Debug)]
pub struct PrecomputedRingData {
    hashed_points: Vec<RistrettoPoint>,
}

impl PrecomputedRingData {
    pub fn hashed_points(&self) -> &[RistrettoPoint] {
        &self.hashed_points
    }

    pub fn verify<Hash>(&self, ring: &Ring) -> bool
    where
        Hash: Digest<OutputSize = U64> + Clone + Default,
    {
        if self.hashed_points.len() != ring.members.len() {
            return false;
        }
        let expected: Vec<_> = ring
            .members
            .iter()
            .map(|p| hash_to_point::<Hash>(&p.compress().to_bytes()))
            .collect();
        expected == self.hashed_points
    }
}

/// Ring of public keys sorted to enforce deterministic ordering.
#[derive(Clone, Debug)]
pub struct Ring {
    members: Vec<RistrettoPoint>,
}

impl Ring {
    pub fn new(mut members: Vec<RistrettoPoint>) -> Self {
        members.sort_unstable_by_key(|p| p.compress().to_bytes());
        Self { members }
    }

    pub fn members(&self) -> &[RistrettoPoint] {
        &self.members
    }

    pub fn precompute<Hash>(&self) -> PrecomputedRingData
    where
        Hash: Digest<OutputSize = U64> + Clone + Default,
    {
        let hashed_points = self
            .members
            .iter()
            .map(|p| hash_to_point::<Hash>(&p.compress().to_bytes()))
            .collect();
        PrecomputedRingData { hashed_points }
    }
}

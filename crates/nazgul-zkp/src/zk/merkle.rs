use halo2_poseidon::ConstantLength;
use halo2_poseidon::{Hash, P128Pow5T3};
use pasta_curves::Fp;
use pasta_curves::group::ff::{Field, PrimeField};
#[cfg(not(feature = "halo2"))]
use sha3::{Digest, Sha3_256};

use crate::error::ZkRingError;

use super::constants::MERKLE_DEPTH;
use super::types::{PublicKey, RingCommitment, RingProof};
#[cfg(feature = "halo2")]
use halo2_proofs::arithmetic::CurveAffine;
#[cfg(feature = "halo2")]
use pasta_curves::group::prime::PrimeCurveAffine as _;

/// Hashes the entire ring into a single Poseidon root.
pub fn commit_ring(members: &[PublicKey]) -> Result<RingCommitment, ZkRingError> {
    let levels = build_levels(members)?;
    let depth = levels.len().saturating_sub(1);
    let missing = MERKLE_DEPTH.saturating_sub(depth);
    let root = extend_root(levels.last().unwrap()[0], missing);
    Ok(RingCommitment::from_bytes(fp_to_bytes(root)))
}

/// Produces the Merkle root and authentication path for the member at `index`.
pub fn prove_membership(
    members: &[PublicKey],
    index: usize,
) -> Result<(RingCommitment, RingProof), ZkRingError> {
    if members.is_empty() {
        return Err(ZkRingError::InvalidInput("ring cannot be empty"));
    }
    if index >= members.len() {
        return Err(ZkRingError::InvalidInput("member index out of range"));
    }

    let levels = build_levels(members)?;
    let mut siblings = Vec::with_capacity(MERKLE_DEPTH);
    let depth = levels.len().saturating_sub(1);
    if depth > MERKLE_DEPTH {
        return Err(ZkRingError::InvalidInput("ring exceeds supported depth"));
    }
    let mut idx = index;

    for level in &levels[..levels.len() - 1] {
        let sibling_idx = idx ^ 1;
        siblings.push(fp_to_bytes(level[sibling_idx]));
        idx >>= 1;
    }

    while siblings.len() < MERKLE_DEPTH {
        siblings.push([0u8; 32]);
    }

    let missing = MERKLE_DEPTH.saturating_sub(depth);
    let root_val = extend_root(levels.last().unwrap()[0], missing);
    let root = RingCommitment::from_bytes(fp_to_bytes(root_val));
    Ok((
        root,
        RingProof::with_path_len(index, siblings, MERKLE_DEPTH),
    ))
}

/// Verifies the provided authentication path using the same Poseidon hash.
pub fn verify_membership(root: &RingCommitment, member: &PublicKey, proof: &RingProof) -> bool {
    if proof.siblings().is_empty() && proof.leaf_index() != 0 {
        return false;
    }

    let mut hash = hash_leaf(member);
    let mut idx = proof.leaf_index();

    for sibling in proof
        .siblings()
        .iter()
        .take(proof.path_len().min(MERKLE_DEPTH))
    {
        let sibling_fp = bytes_to_field(sibling);
        if idx & 1 == 0 {
            hash = hash_internal(hash, sibling_fp);
        } else {
            hash = hash_internal(sibling_fp, hash);
        }
        idx >>= 1;
    }

    fp_to_bytes(hash) == *root.as_bytes()
}

fn build_levels(members: &[PublicKey]) -> Result<Vec<Vec<Fp>>, ZkRingError> {
    if members.is_empty() {
        return Err(ZkRingError::InvalidInput("ring cannot be empty"));
    }

    #[cfg(feature = "halo2")]
    let mut leaves: Vec<Fp> = members
        .iter()
        .map(|pk| {
            if let Some(point) = pk.to_affine() {
                if bool::from(point.is_identity()) {
                    return Err(ZkRingError::InvalidInput("invalid public key"));
                }
                let coords = point.coordinates().unwrap();
                let x = *coords.x();
                let y = *coords.y();
                Ok(poseidon_hash([x, y]))
            } else {
                Err(ZkRingError::InvalidInput("invalid public key"))
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    #[cfg(not(feature = "halo2"))]
    let mut leaves: Vec<Fp> = members.iter().map(hash_leaf).collect();
    let padded_len = leaves.len().next_power_of_two();
    leaves.resize(padded_len, Fp::ZERO);

    let mut levels = vec![leaves];
    while levels.last().unwrap().len() > 1 {
        let current = levels.last().unwrap();
        let mut next = Vec::with_capacity(current.len().div_ceil(2));
        for chunk in current.chunks(2) {
            let left = chunk[0];
            let right = if chunk.len() == 2 { chunk[1] } else { Fp::ZERO };
            next.push(hash_internal(left, right));
        }
        if next.len() & 1 == 1 && next.len() > 1 {
            next.push(Fp::ZERO);
        }
        levels.push(next);
    }

    Ok(levels)
}

#[cfg(feature = "halo2")]
pub(crate) fn hash_leaf(pk: &PublicKey) -> Fp {
    // Leaf = Poseidon(x, y) where (x,y) are Pallas affine coordinates.
    if let Some(point) = pk.to_affine() {
        // Identity point has no affine coordinates; treat as invalid/zero leaf.
        if bool::from(point.is_identity()) {
            return Fp::ZERO;
        }
        let coords = point.coordinates();
        // Safe unwrap due to non-identity guard.
        let coords = coords.unwrap();
        let x = *coords.x();
        let y = *coords.y();
        return poseidon_hash([x, y]);
    }
    Fp::ZERO
}

#[cfg(not(feature = "halo2"))]
pub(crate) fn hash_leaf(pk: &PublicKey) -> Fp {
    // Fallback for non-halo2 builds: SHA3 → Fp (developer mode/testing only).
    let mut hasher = Sha3_256::new();
    hasher.update(pk.as_bytes());
    let digest = hasher.finalize();
    bytes_to_field(&digest)
}

fn hash_internal(left: Fp, right: Fp) -> Fp {
    poseidon_hash([left, right])
}

fn poseidon_hash<const L: usize>(message: [Fp; L]) -> Fp {
    Hash::<Fp, P128Pow5T3, ConstantLength<L>, 3, 2>::init().hash(message)
}

fn extend_root(mut root: Fp, extra_levels: usize) -> Fp {
    for _ in 0..extra_levels {
        root = hash_internal(root, Fp::ZERO);
    }
    root
}

fn bytes_to_field(bytes: &[u8]) -> Fp {
    let mut repr = <Fp as PrimeField>::Repr::default();
    let take = repr.len();
    if bytes.len() >= take {
        repr.copy_from_slice(&bytes[bytes.len() - take..]);
    } else {
        repr[..bytes.len()].copy_from_slice(bytes);
    }
    Fp::from_repr(repr).unwrap_or_else(|| Fp::ZERO)
}

fn fp_to_bytes(value: Fp) -> [u8; 32] {
    value.to_repr()
}

#[cfg(feature = "halo2")]
pub fn partial_root(member: &PublicKey, proof: &RingProof, layers: usize) -> Fp {
    let mut hash = hash_leaf(member);
    let mut idx = proof.leaf_index();
    for (_level, sibling) in proof
        .siblings()
        .iter()
        .enumerate()
        .take(layers.min(MERKLE_DEPTH))
    {
        let sibling_fp = bytes_to_field(sibling);
        if idx & 1 == 0 {
            hash = hash_internal(hash, sibling_fp);
        } else {
            hash = hash_internal(sibling_fp, hash);
        }
        idx >>= 1;
    }
    hash
}

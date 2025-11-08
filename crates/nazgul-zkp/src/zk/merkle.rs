use halo2_poseidon::ConstantLength;
use halo2_poseidon::{Hash, P128Pow5T3};
use pasta_curves::Fp;
use pasta_curves::group::ff::{Field, PrimeField};
use sha3::{Digest, Sha3_256};

use super::types::{PublicKey, RingCommitment};

/// Hashes the entire ring into a single Poseidon root.  The tree is a simple
/// binary Merkle tree with Poseidon (width=3, rate=2) internal nodes.  Leaves
/// are derived from public keys via SHA3-256 before being injected into the
/// Pasta Fp field.
pub fn commit_ring(members: &[PublicKey]) -> RingCommitment {
    let mut leaves: Vec<Fp> = members.iter().map(hash_leaf).collect();
    if leaves.is_empty() {
        return RingCommitment::zero();
    }

    // Pad to a power of two so the tree is balanced.  Empty slots are treated
    // as zero hashes, which is fine because Poseidon is collision-resistant.
    while leaves.len() & (leaves.len() - 1) != 0 {
        leaves.push(Fp::ZERO);
    }

    let mut level = leaves;
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for chunk in level.chunks(2) {
            let left = chunk[0];
            let right = if chunk.len() == 2 { chunk[1] } else { Fp::ZERO };
            next.push(hash_internal(left, right));
        }
        if next.len() > 1 && next.len() & 1 == 1 {
            next.push(Fp::ZERO);
        }
        level = next;
    }

    RingCommitment::from_bytes(fp_to_bytes(level[0]))
}

fn hash_leaf(pk: &PublicKey) -> Fp {
    // Hash the public key bytes to random-looking data, ensuring we have a
    // uniform-ish field element even if the key is not already a Pasta point.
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

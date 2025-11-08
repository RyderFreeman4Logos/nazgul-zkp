use sha3::{Digest, Sha3_256};

use super::types::{PublicKey, RingCommitment};

/// Computes a placeholder commitment by hashing the concatenation of the leaf
/// hashes.  Each leaf hash is `SHA3-256(pk_bytes)`.  This keeps the API usable
/// while we work on the actual Sinsemilla/Poseidon Merkle tree.
pub fn commit_ring(members: &[PublicKey]) -> RingCommitment {
    let mut leaf_hashes = Vec::with_capacity(members.len());
    for member in members {
        let mut leaf_hasher = Sha3_256::new();
        leaf_hasher.update(member.as_bytes());
        let digest = leaf_hasher.finalize();
        leaf_hashes.push(digest);
    }

    let mut root_hasher = Sha3_256::new();
    for digest in &leaf_hashes {
        root_hasher.update(digest);
    }
    let mut root = [0u8; 32];
    root.copy_from_slice(&root_hasher.finalize());
    RingCommitment::from_bytes(root)
}

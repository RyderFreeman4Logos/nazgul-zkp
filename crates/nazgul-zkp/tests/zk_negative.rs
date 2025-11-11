// Negative tests that do not require heavy Halo2 proving.

#[allow(unused_imports)]
use nazgul_zkp::zk::types::PublicKey;
use nazgul_zkp::{ring_membership_proof, ring_membership_verify};

#[test]
fn verify_membership_rejects_wrong_index() {
    // Build a small ring of valid Pallas keys.
    let members: Vec<_> = (1..=4)
        .map(|i| {
            #[cfg(feature = "halo2")]
            {
                use pasta_curves::pallas;
                let sk = nazgul_zkp::zk::types::SigningKey::from_scalar(pallas::Scalar::from(i as u64));
                sk.derive_public_key().expect("valid pk")
            }
            #[cfg(not(feature = "halo2"))]
            {
                let mut bytes = [0u8; 32];
                bytes[0] = i as u8;
                PublicKey::from_bytes(bytes)
            }
        })
        .collect();

    let (root, mut proof) = ring_membership_proof(&members, 1).expect("proof");
    // Tamper the leaf index so the path directions mismatch.
    proof = nazgul_zkp::zk::types::RingProof::new(2, proof.siblings().to_vec());
    assert!(!ring_membership_verify(&root, &members[1], &proof));
}

#[test]
fn verify_membership_rejects_tampered_sibling() {
    let members: Vec<_> = (1..=3)
        .map(|i| {
            #[cfg(feature = "halo2")]
            {
                use pasta_curves::pallas;
                let sk = nazgul_zkp::zk::types::SigningKey::from_scalar(pallas::Scalar::from(i as u64));
                sk.derive_public_key().expect("valid pk")
            }
            #[cfg(not(feature = "halo2"))]
            {
                let mut bytes = [0u8; 32];
                bytes[0] = i as u8;
                PublicKey::from_bytes(bytes)
            }
        })
        .collect();
    let (root, proof) = ring_membership_proof(&members, 0).expect("proof");
    let mut sibs = proof.siblings().to_vec();
    sibs[0][0] ^= 1; // flip a bit in first sibling
    let bad = nazgul_zkp::zk::types::RingProof::new(proof.leaf_index(), sibs);
    assert!(!ring_membership_verify(&root, &members[0], &bad));
}

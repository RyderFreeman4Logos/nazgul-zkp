use nazgul_zkp::zk::merkle::{prove_membership, verify_membership};
use nazgul_zkp::zk::types::{DomainTag, PublicKey, RingProof, SigningKey};
use nazgul_zkp::zk::{RingSigner, ring_commit, ring_sign, ring_verify};

#[test]
fn ring_commit_rejects_empty_set() {
    let result = ring_commit(&[]);
    assert!(result.is_err());
}

#[test]
fn placeholder_sign_flow_is_callable() {
    let pk = PublicKey::from_bytes([1u8; 32]);
    let ring = vec![pk];
    let sk = SigningKey::from_bytes([2u8; 32]);
    let ctx = RingSigner::new(sk, &ring, b"msg").with_domain(DomainTag::new([0u8; 16]));
    let sig_err = ring_sign(ctx).unwrap_err();
    assert!(sig_err.to_string().contains("operation"));

    let verify_err = ring_verify(&Default::default()).unwrap_err();
    assert!(verify_err.to_string().contains("operation"));
}

#[test]
fn merkle_proof_roundtrip() {
    let members: Vec<_> = (0..5)
        .map(|i| {
            let mut bytes = [0u8; 32];
            bytes[0] = i as u8;
            PublicKey::from_bytes(bytes)
        })
        .collect();

    let (root, proof) = prove_membership(&members, 2).expect("valid proof");
    assert!(verify_membership(&root, &members[2], &proof));

    let mut bad_siblings = proof.siblings().to_vec();
    bad_siblings[0][0] ^= 0x01;
    let bad = RingProof::new(proof.leaf_index(), bad_siblings);
    assert!(!verify_membership(&root, &members[2], &bad));

    assert!(prove_membership(&members, members.len()).is_err());
}

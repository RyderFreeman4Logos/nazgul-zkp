use nazgul_zkp::zk::types::{DomainTag, PublicKey, RingProof, SigningKey};
use nazgul_zkp::{
    RingSigner, ring_commit, ring_membership_proof, ring_membership_verify, ring_sign, ring_verify,
};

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

    let verify_err = ring_verify(&Default::default(), b"msg").unwrap_err();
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

    let (root, proof) = ring_membership_proof(&members, 2).expect("valid proof");
    assert!(ring_membership_verify(&root, &members[2], &proof));

    let mut bad_siblings = proof.siblings().to_vec();
    bad_siblings[0][0] ^= 0x01;
    let bad = RingProof::new(proof.leaf_index(), bad_siblings);
    assert!(!ring_membership_verify(&root, &members[2], &bad));

    assert!(ring_membership_proof(&members, members.len()).is_err());
}

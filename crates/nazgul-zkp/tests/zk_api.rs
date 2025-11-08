use nazgul_zkp::zk::types::{DomainTag, PublicKey, SigningKey};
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
    // Depending on whether the feature is enabled we either hit the
    // FeatureDisabled or Unimplemented branch.
    assert!(sig_err.to_string().contains("operation"));

    let verify_err = ring_verify(&Default::default()).unwrap_err();
    assert!(verify_err.to_string().contains("operation"));
}

// Negative tests that do not require heavy Halo2 proving.

#[cfg(feature = "halo2")]
use nazgul_zkp::zk::types::DomainTag;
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
                let sk =
                    nazgul_zkp::zk::types::SigningKey::from_scalar(pallas::Scalar::from(i as u64));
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
                let sk =
                    nazgul_zkp::zk::types::SigningKey::from_scalar(pallas::Scalar::from(i as u64));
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

#[test]
fn ring_commit_rejects_invalid_pk_under_halo2() {
    #[cfg(feature = "halo2")]
    {
        use nazgul_zkp::zk::types::PublicKey;
        // Invalid bytes that do not decode to a Pallas point.
        let members = vec![PublicKey::from_bytes([0u8; 32])];
        let err = nazgul_zkp::ring_commit(&members).unwrap_err();
        assert!(
            err.to_string().contains("invalid public key")
                || err.to_string().contains("ring cannot be empty")
        );
    }
}

#[test]
#[ignore = "heavy proof generation; run explicitly"]
fn signature_verifier_rejects_root_tamper() {
    if std::env::var_os("NAZGUL_ZKP_RUN_PROOF").is_none() {
        eprintln!("skip heavy proof test: set NAZGUL_ZKP_RUN_PROOF=1 to run");
        return;
    }
    #[cfg(feature = "halo2")]
    {
        #[allow(unused_imports)]
        use nazgul_zkp::zk::types::SigningKey;
        use pasta_curves::pallas;
        // Build a small valid ring and sign.
        let signers: Vec<_> = (1..=3)
            .map(|i| SigningKey::from_scalar(pallas::Scalar::from(i as u64)))
            .collect();
        let members: Vec<_> = signers
            .iter()
            .map(|sk| sk.derive_public_key().unwrap())
            .collect();
        let sig = nazgul_zkp::ring_sign(
            nazgul_zkp::RingSigner::new(signers[1], &members, b"neg-root")
                .with_member_index(1)
                .with_domain(DomainTag::new(*b"domain-for-tests")),
        )
        .expect("sign");
        // Tamper ring_root in signature and expect verify to fail.
        let mut bad = sig.clone();
        let mut root = *bad.ring_root.as_bytes();
        root[0] ^= 1;
        bad.ring_root = nazgul_zkp::zk::types::RingCommitment::from_bytes(root);
        assert!(nazgul_zkp::ring_verify(&bad, b"neg-root").is_err());
    }
}

#[test]
#[ignore = "heavy proof generation; run explicitly"]
fn signature_verifier_rejects_layer_mismatch() {
    if std::env::var_os("NAZGUL_ZKP_RUN_PROOF").is_none() {
        eprintln!("skip heavy proof test: set NAZGUL_ZKP_RUN_PROOF=1 to run");
        return;
    }
    #[cfg(feature = "halo2")]
    {
        use nazgul_zkp::zk::types::SigningKey;
        use pasta_curves::pallas;
        let sk = SigningKey::from_scalar(pallas::Scalar::from(7u64));
        let members = vec![
            SigningKey::from_scalar(pallas::Scalar::from(5u64))
                .derive_public_key()
                .unwrap(),
            sk.derive_public_key().unwrap(),
        ];
        let mut sig = nazgul_zkp::ring_sign(
            nazgul_zkp::RingSigner::new(sk, &members, b"neg-layer")
                .with_member_index(1)
                .with_merkle_layers(0),
        )
        .expect("sign");
        // Mutate the recorded layers to a non-zero value; circuit vk/instances won't match.
        sig.merkle_layers = Some(1);
        assert!(nazgul_zkp::ring_verify(&sig, b"neg-layer").is_err());
    }
}

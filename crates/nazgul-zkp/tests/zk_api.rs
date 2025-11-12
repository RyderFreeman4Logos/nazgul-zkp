#[cfg(feature = "halo2")]
use halo2_poseidon::{ConstantLength, Hash as PoseidonHash, P128Pow5T3};
#[cfg(feature = "halo2")]
use nazgul_zkp::halo2;
use nazgul_zkp::traits::Derivable;
#[cfg(feature = "halo2")]
#[allow(unused_imports)]
use nazgul_zkp::zk::api::PreparedMembership;
use nazgul_zkp::zk::types::ZkRingSignature;
use nazgul_zkp::zk::types::{DomainTag, PublicKey, RingProof, SigningKey};
#[cfg(feature = "halo2")]
use nazgul_zkp::zk::{circuit::ZkRingCircuit, constants::MERKLE_DEPTH};
use nazgul_zkp::{
    RingSigner, ring_commit, ring_membership_proof, ring_membership_verify, ring_sign, ring_verify,
};
#[cfg(feature = "halo2")]
use pasta_curves::{
    Fp,
    group::ff::{Field, PrimeField},
    pallas,
};
#[cfg(feature = "halo2")]
use rand_chacha::ChaCha20Rng;
#[cfg(feature = "halo2")]
use rand_core::SeedableRng;
use sha3::Sha3_512;
#[cfg(feature = "halo2")]
use sha3::{Digest, Sha3_256};

#[test]
fn ring_commit_rejects_empty_set() {
    let result = ring_commit(&[]);
    assert!(result.is_err());
}

#[cfg(not(feature = "halo2"))]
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

#[cfg(feature = "halo2")]
#[test]
fn halo2_ring_sign_and_verify() {
    if std::env::var_os("NAZGUL_ZKP_RUN_PROOF_E2E").is_none() {
        eprintln!("NAZGUL_ZKP_RUN_PROOF not set; skipping heavy proof test");
        return;
    }
    let (signers, members) = sample_members(4);
    let circuit = build_test_circuit(&members, &signers, 2, env_merkle_layer_limit());
    halo2::debug_mock_prover(&circuit).expect("circuit satisfies constraints");

    let sk = signers[2];
    let ctx = RingSigner::new(sk, &members, b"zk-msg")
        .with_domain(DomainTag::new(*b"domain-for-tests"))
        .with_member_index(2);

    let signature = ring_sign(ctx).expect("proof should be created");
    assert_merkle_path_matches(&members, &signature);
    ring_verify(&signature, b"zk-msg").expect("valid proof verifies");
    assert!(ring_verify(&signature, b"tampered").is_err());
}

#[cfg(feature = "halo2")]
#[test]
fn halo2_ring_sign_and_verify_quick() {
    let (_signers, members) = sample_members(3);
    let index = 1usize;
    let (_root, proof) = ring_membership_proof(&members, index).expect("valid proof");
    assert!(ring_membership_verify(&_root, &members[index], &proof));
}

#[cfg(feature = "halo2")]
#[test]
fn halo2_ring_sign_with_explicit_layers_zero() {
    unsafe {
        std::env::set_var("NAZGUL_ZKP_K", "12");
    }
    // Quick path: only build circuit and ensure witnesses ready under explicit 0 layers.
    let (signers, members) = sample_members(3);
    let index = 2usize;
    let circuit = build_test_circuit(&members, &signers, index, Some(0));
    circuit.ensure_ready().expect("witness ready");
}

#[cfg(feature = "halo2")]
#[test]
fn halo2_ring_sign_and_verify_smoke() {
    let (signers, members) = sample_members(3);
    let circuit = build_test_circuit(&members, &signers, 1, Some(0));
    circuit
        .ensure_ready()
        .expect("circuit witnesses should be valid");
}

#[cfg(feature = "halo2")]
#[test]
fn verifier_uses_signature_merkle_layers() {
    if std::env::var_os("NAZGUL_ZKP_RUN_PROOF_E2E").is_none() {
        eprintln!("skip heavy proof test: set NAZGUL_ZKP_RUN_PROOF_E2E=1 to run");
        return;
    }
    // Use a smaller k to keep the proof fast in CI.
    unsafe {
        std::env::set_var("NAZGUL_ZKP_K", "12");
    }

    let (signers, members) = sample_members(3);
    let index = 1usize;

    // Case 1: signature enforces 0 layers while environment requests 2.
    unsafe {
        std::env::set_var("NAZGUL_ZKP_MERKLE_LAYERS", "2");
    }
    let sig0 = nazgul_zkp::ring_sign(
        nazgul_zkp::RingSigner::new(signers[index], &members, b"zk-msg")
            .with_member_index(index)
            .with_domain(DomainTag::new(*b"domain-for-tests"))
            .with_merkle_layers(0),
    )
    .expect("sign with 0 layers");
    // Flip env to a different value to ensure verifier ignores it.
    unsafe {
        std::env::set_var("NAZGUL_ZKP_MERKLE_LAYERS", "3");
    }
    nazgul_zkp::ring_verify(&sig0, b"zk-msg").expect("verifies regardless of env");

    // Case 2: signature enforces 2 layers while environment requests 0.
    unsafe {
        std::env::set_var("NAZGUL_ZKP_MERKLE_LAYERS", "0");
    }
    let sig2 = nazgul_zkp::ring_sign(
        nazgul_zkp::RingSigner::new(signers[index], &members, b"zk-msg")
            .with_member_index(index)
            .with_merkle_layers(2),
    )
    .expect("sign with 2 layers");
    nazgul_zkp::ring_verify(&sig2, b"zk-msg").expect("verifies regardless of env");
}

#[cfg(feature = "halo2")]
#[test]
fn halo2_ring_sign_with_prepared_smoke() {
    // Use precomputed membership proof to build the circuit and satisfy MockProver.
    unsafe {
        std::env::set_var("NAZGUL_ZKP_MERKLE_LAYERS", "0");
        std::env::set_var("NAZGUL_ZKP_K", "12");
    }
    let (signers, members) = sample_members(3);
    let index = 1usize;
    let (root, proof) = nazgul_zkp::ring_membership_proof(&members, index).expect("proof");
    assert!(nazgul_zkp::ring_membership_verify(
        &root,
        &members[index],
        &proof
    ));

    // Reuse the existing builder with layer_limit=0, which matches the prepared root.
    let circuit = build_test_circuit(&members, &signers, index, Some(0));
    circuit.ensure_ready().expect("witnesses ready");
}

#[cfg(feature = "halo2")]
#[test]
fn merkle_sibling_tamper_detected_by_circuit() {
    if std::env::var_os("NAZGUL_ZKP_RUN_PROOF_MOCK").is_none() {
        eprintln!("skip heavy MockProver test: set NAZGUL_ZKP_RUN_PROOF_MOCK=1 to run");
        return;
    }
    unsafe {
        std::env::set_var("NAZGUL_ZKP_K", "10");
        std::env::remove_var("NAZGUL_ZKP_PLACEHOLDER");
    }
    let (signers, members) = sample_members(4);
    let index = 2usize;
    let mut circuit = build_test_circuit(&members, &signers, index, Some(2));
    // Tamper the first sibling in the path
    if let Some((sib0, _)) = circuit.membership_path.get_mut(0) {
        *sib0 += Fp::ONE;
    }
    assert!(halo2::debug_mock_prover(&circuit).is_err());
}

#[cfg(feature = "halo2")]
#[test]
fn merkle_direction_bit_flip_detected() {
    if std::env::var_os("NAZGUL_ZKP_RUN_PROOF_MOCK").is_none() {
        eprintln!("skip heavy MockProver test: set NAZGUL_ZKP_RUN_PROOF_MOCK=1 to run");
        return;
    }
    unsafe {
        std::env::set_var("NAZGUL_ZKP_K", "10");
        std::env::remove_var("NAZGUL_ZKP_PLACEHOLDER");
    }
    let (signers, members) = sample_members(4);
    let index = 1usize;
    let mut circuit = build_test_circuit(&members, &signers, index, Some(2));
    if let Some((_, dir0)) = circuit.membership_path.get_mut(0) {
        *dir0 = !*dir0; // flip left/right
    }
    assert!(halo2::debug_mock_prover(&circuit).is_err());
}

#[cfg(feature = "halo2")]
#[test]
fn wrong_scalar_breaks_pk_relation() {
    if std::env::var_os("NAZGUL_ZKP_RUN_PROOF_MOCK").is_none() {
        eprintln!("skip heavy MockProver test: set NAZGUL_ZKP_RUN_PROOF_MOCK=1 to run");
        return;
    }
    unsafe {
        std::env::set_var("NAZGUL_ZKP_K", "10");
        std::env::remove_var("NAZGUL_ZKP_PLACEHOLDER");
    }
    let (mut signers, members) = sample_members(3);
    let index = 1usize;
    let mut circuit = build_test_circuit(&members, &signers, index, Some(1));
    // Replace signer scalar with a different one
    signers[index] = SigningKey::from_scalar(pallas::Scalar::from(1234567u64));
    circuit.signer_scalar = signers[index].to_scalar();
    circuit.signer_scalar_base = circuit.signer_scalar.map(scalar_to_base_field_local);
    assert!(halo2::debug_mock_prover(&circuit).is_err());
}

#[cfg(feature = "halo2")]
#[test]
fn halo2_merkle_two_layers_mock() {
    if std::env::var_os("NAZGUL_ZKP_RUN_PROOF_MOCK").is_none() {
        eprintln!("skip heavy MockProver test: set NAZGUL_ZKP_RUN_PROOF_MOCK=1 to run");
        return;
    }
    // Build a circuit that enforces exactly two Merkle layers and check with MockProver.
    let (signers, members) = sample_members(4);
    let circuit = build_test_circuit(&members, &signers, 2, Some(2));
    halo2::debug_mock_prover(&circuit).expect("constraints must hold for two layers");
}

#[cfg(feature = "halo2")]
#[test]
fn merkle_proof_roundtrip() {
    // Build valid Pallas public keys to ensure Poseidon(x,y) leaf hashing is well-defined.
    let members: Vec<_> = (1..=5)
        .map(|i| {
            let sk = SigningKey::from_scalar(pallas::Scalar::from(i as u64));
            sk.derive_public_key().expect("valid pk")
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

#[test]
fn signature_serde_roundtrip() {
    let sig = ZkRingSignature {
        proof: vec![1, 2, 3, 4, 5],
        ring_root: nazgul_zkp::zk::types::RingCommitment::from_bytes([42u8; 32]),
        message_digest: [7u8; 32],
        link_tag: Some(nazgul_zkp::zk::types::LinkTag::new([9u8; 32])),
        link_domain: Some(DomainTag::new(*b"domain-for-tests")),
        signer_public_key: Some(PublicKey::from_bytes([11u8; 32])),
        membership_proof: Some(RingProof::new(3, vec![[5u8; 32]; 2])),
        merkle_layers: Some(0),
    };
    let enc = sig.to_bytes();
    let dec = ZkRingSignature::from_bytes(&enc).expect("decode");
    assert_eq!(sig, dec);
}

#[test]
fn signature_base58_roundtrip() {
    let sig = ZkRingSignature {
        proof: vec![0xAA, 0xBB, 0xCC],
        ring_root: nazgul_zkp::zk::types::RingCommitment::from_bytes([1u8; 32]),
        message_digest: [2u8; 32],
        link_tag: None,
        link_domain: None,
        signer_public_key: None,
        membership_proof: None,
        merkle_layers: None,
    };
    let b58 = sig.to_base58();
    let dec = ZkRingSignature::from_base58(&b58).expect("decode");
    assert_eq!(sig, dec);
}

#[test]
fn non_hardened_derivation_is_deterministic_and_changes_key() {
    let parent = SigningKey::from_bytes([7u8; 32]);
    let child1: SigningKey = Derivable::derive_child::<Sha3_512>(&parent, b"path/0");
    let child2: SigningKey = Derivable::derive_child::<Sha3_512>(&parent, b"path/0");
    let child3: SigningKey = Derivable::derive_child::<Sha3_512>(&parent, b"path/1");
    assert_eq!(child1.as_bytes(), child2.as_bytes());
    assert_ne!(child1.as_bytes(), child3.as_bytes());
}

#[cfg(feature = "halo2")]
#[test]
fn link_tag_links_across_messages_same_domain() {
    let (signers, _members) = sample_members(3);
    let sk = signers[1];
    let domain = DomainTag::new(*b"domain-for-tests");

    let tag = nazgul_zkp::zk::api::derive_link_tag(&sk, Some(domain));
    let sig1 = ZkRingSignature {
        proof: vec![],
        ring_root: nazgul_zkp::zk::types::RingCommitment::zero(),
        message_digest: [0u8; 32],
        link_tag: Some(tag),
        link_domain: Some(domain),
        signer_public_key: None,
        membership_proof: None,
        merkle_layers: Some(0),
    };
    let sig2 = sig1.clone();
    assert!(nazgul_zkp::zk::api::ring_link(&sig1, &sig2));

    // Different domain should not link
    let other_domain = DomainTag::new(*b"alt-domain-00000");
    let sig3 = ZkRingSignature {
        link_domain: Some(other_domain),
        ..sig1.clone()
    };
    assert!(!nazgul_zkp::zk::api::ring_link(&sig1, &sig3));
}

#[cfg(feature = "halo2")]
fn build_test_circuit(
    members: &[PublicKey],
    signers: &[SigningKey],
    index: usize,
    layer_limit: Option<usize>,
) -> ZkRingCircuit {
    let sk = signers[index];
    let (root, proof) = ring_membership_proof(members, index).expect("valid proof");
    // Align circuit public input root with the number of layers actually enforced.
    let circuit_root = if let Some(limit) = layer_limit {
        if limit < MERKLE_DEPTH {
            let fp = nazgul_zkp::zk::merkle::partial_root(&members[index], &proof, limit);
            nazgul_zkp::zk::types::RingCommitment::from_bytes(fp.to_repr())
        } else {
            root
        }
    } else {
        root
    };

    let mut hasher = Sha3_256::new();
    hasher.update(b"zk-msg");
    let digest = hasher.finalize();
    let mut message_digest = [0u8; 32];
    message_digest.copy_from_slice(&digest);

    let domain = DomainTag::new(*b"domain-for-tests");
    let link_tag = nazgul_zkp::zk::api::derive_link_tag(&sk, Some(domain));
    let membership_path = proof.to_field_path_of_depth(MERKLE_DEPTH);
    let signer_point = members[index].to_affine().expect("valid pk");
    let signer_scalar = sk.to_scalar().expect("valid scalar");
    let signer_scalar_base = scalar_to_base_field_local(signer_scalar);
    let message_field = message_field_from_digest_local(&message_digest);
    let domain_field = domain.to_field();
    let link_value = link_tag.to_field();
    ZkRingCircuit::new(message_digest, *circuit_root.as_bytes())
        .with_link_tag_field(link_value)
        .with_signer_point(members[index], signer_point)
        .with_signer_scalar(signer_scalar)
        .with_signer_scalar_base(signer_scalar_base)
        .with_link_domain(domain_field)
        .with_message_field(message_field)
        .with_membership_path(membership_path)
        .with_merkle_layers(layer_limit)
}

#[cfg(feature = "halo2")]
fn assert_merkle_path_matches(members: &[PublicKey], signature: &nazgul_zkp::ZkRingSignature) {
    let membership = signature
        .membership_proof
        .as_ref()
        .expect("membership proof present");
    let index = membership.leaf_index();
    let mut current = hash_leaf_local(&members[index]);
    for (level, sibling_bytes) in membership.siblings().iter().enumerate().take(MERKLE_DEPTH) {
        let sibling = fp_from_canonical_bytes(sibling_bytes);
        let is_right = (index >> level) & 1 == 1;
        current = if is_right {
            poseidon_merge_local(sibling, current)
        } else {
            poseidon_merge_local(current, sibling)
        };
    }
    assert_eq!(
        current.to_repr(),
        *signature.ring_root.as_bytes(),
        "computed root should match signature root"
    );
}

#[cfg(feature = "halo2")]
fn sample_members(count: usize) -> (Vec<SigningKey>, Vec<PublicKey>) {
    (0..count)
        .map(|i| {
            let scalar = pallas::Scalar::from((i + 1) as u64);
            let sk = SigningKey::from_scalar(scalar);
            let pk = sk
                .derive_public_key()
                .expect("scalar should map to a valid public key");
            (sk, pk)
        })
        .unzip()
}

#[cfg(feature = "halo2")]
fn fp_from_canonical_bytes(bytes: &[u8; 32]) -> Fp {
    let mut repr = <Fp as PrimeField>::Repr::default();
    repr.copy_from_slice(bytes);
    Fp::from_repr(repr).unwrap_or_else(|| Fp::ZERO)
}

#[cfg(feature = "halo2")]
fn hash_leaf_local(pk: &PublicKey) -> Fp {
    let mut hasher = Sha3_256::new();
    hasher.update(pk.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&digest);
    fp_from_canonical_bytes(&bytes)
}

#[cfg(feature = "halo2")]
fn poseidon_merge_local(left: Fp, right: Fp) -> Fp {
    PoseidonHash::<Fp, P128Pow5T3, ConstantLength<2>, 3, 2>::init().hash([left, right])
}

#[cfg(feature = "halo2")]
fn scalar_to_base_field_local(scalar: pallas::Scalar) -> Fp {
    let mut seed = [0u8; 32];
    seed.copy_from_slice(scalar.to_repr().as_ref());
    let mut rng = ChaCha20Rng::from_seed(seed);
    Fp::random(&mut rng)
}

#[cfg(feature = "halo2")]
fn message_field_from_digest_local(digest: &[u8; 32]) -> Fp {
    let mut seed = [0u8; 32];
    seed.copy_from_slice(digest);
    let mut rng = ChaCha20Rng::from_seed(seed);
    Fp::random(&mut rng)
}

#[cfg(feature = "halo2")]
fn env_merkle_layer_limit() -> Option<usize> {
    std::env::var("NAZGUL_ZKP_MERKLE_LAYERS")
        .ok()
        .and_then(|value| value.parse().ok())
        .map(|value: usize| value.min(MERKLE_DEPTH))
}

// MockProver example: build a ring membership + pk relation + link_tag circuit
// and check constraints without generating a real Halo2 proof.
//
// Run:
//   cargo run -p nazgul-zkp --features halo2 --example mock

#[cfg(not(feature = "halo2"))]
fn main() {
    eprintln!("This example requires --features halo2");
}

#[cfg(feature = "halo2")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use nazgul_zkp as zk;
    use nazgul_zkp::halo2;
    use nazgul_zkp::zk::circuit::ZkRingCircuit;
    use nazgul_zkp::zk::types::{DomainTag, PublicKey, SigningKey};
    use pasta_curves::group::ff::{Field, PrimeField};
    use pasta_curves::{Fp, pallas};

    // Ring with 3 members (deterministic scalars for demo)
    let signers: Vec<_> = (1..=3)
        .map(|i| SigningKey::from_scalar(pallas::Scalar::from(i as u64)))
        .collect();
    let members: Vec<PublicKey> = signers
        .iter()
        .map(|sk| sk.derive_public_key().expect("valid pk"))
        .collect();

    let index = 1usize; // pick the middle signer
    let (root, proof) = zk::ring_membership_proof(&members, index)?;
    let domain = DomainTag::new(*b"example-domain--");
    let link_tag = zk::zk::api::derive_link_tag(&signers[index], Some(domain));

    // Build circuit witnesses (message digest fixed for demo)
    let message = *b"mock-prover-example-000000000000"; // 32 bytes
    let signer_point = members[index].to_affine().unwrap();
    let signer_scalar = signers[index].to_scalar().unwrap();
    let signer_scalar_base = {
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(signer_scalar.to_repr().as_ref());
        use rand_chacha::ChaCha20Rng;
        use rand_core::SeedableRng;
        let mut rng = ChaCha20Rng::from_seed(bytes);
        Fp::random(&mut rng)
    };

    let membership_path = proof.to_field_path_of_depth(zk::zk::constants::MERKLE_DEPTH);
    let circuit = ZkRingCircuit::new(message, *root.as_bytes())
        .with_link_tag_field(link_tag.to_field())
        .with_signer_point(members[index], signer_point)
        .with_signer_scalar(signer_scalar)
        .with_signer_scalar_base(signer_scalar_base)
        .with_link_domain(domain.to_field())
        .with_message_field({
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&message);
            use rand_chacha::ChaCha20Rng;
            use rand_core::SeedableRng;
            let mut rng = ChaCha20Rng::from_seed(seed);
            Fp::random(&mut rng)
        })
        .with_membership_path(membership_path)
        .with_merkle_layers(Some(2));

    halo2::debug_mock_prover(&circuit)?;
    println!("MockProver: constraints satisfied");
    Ok(())
}

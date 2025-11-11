// Heavy negative tests that exercise the Halo2 circuit via MockProver.

#![cfg(feature = "halo2")]

use nazgul_zkp::halo2;
use nazgul_zkp::ring_membership_proof;
use nazgul_zkp::zk::circuit::ZkRingCircuit;
use nazgul_zkp::zk::types::{DomainTag, PublicKey, SigningKey};
use pasta_curves::group::ff::{Field, PrimeField};
use pasta_curves::{Fp, pallas};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use sha3::{Digest, Sha3_256};

fn make_members(n: usize) -> (Vec<SigningKey>, Vec<PublicKey>) {
    (1..=n)
        .map(|i| {
            let sk = SigningKey::from_scalar(pallas::Scalar::from(i as u64));
            let pk = sk.derive_public_key().unwrap();
            (sk, pk)
        })
        .unzip()
}

#[test]
#[ignore = "runs MockProver; enable when needed"]
fn heavy_merkle_path_tamper_fails_mockprover() {
    if std::env::var_os("NAZGUL_ZKP_RUN_PROOF").is_none() {
        eprintln!("skip heavy MockProver test: set NAZGUL_ZKP_RUN_PROOF=1 to run");
        return;
    }
    let (signers, members) = make_members(4);
    let index = 2usize;
    let (root, proof) = ring_membership_proof(&members, index).unwrap();
    let domain = DomainTag::new(*b"domain-for-tests");
    let link_tag = nazgul_zkp::zk::api::derive_link_tag(&signers[index], Some(domain));
    let mut path = proof.to_field_path_of_depth(nazgul_zkp::zk::constants::MERKLE_DEPTH);
    if let Some((sib0, _)) = path.get_mut(0) {
        *sib0 += Fp::ONE;
    }
    let mut hasher = Sha3_256::new();
    hasher.update(b"heavy-neg");
    let digest = hasher.finalize();
    let mut msg = [0u8; 32];
    msg.copy_from_slice(&digest);
    let circuit = ZkRingCircuit::new(msg, *root.as_bytes())
        .with_link_tag_field(link_tag.to_field())
        .with_signer_point(members[index], members[index].to_affine().unwrap())
        .with_signer_scalar(signers[index].to_scalar().unwrap())
        .with_signer_scalar_base(scalar_to_base_field_local(
            signers[index].to_scalar().unwrap(),
        ))
        .with_link_domain(domain.to_field())
        .with_message_field(field_from_hash_bytes_local(&msg))
        .with_membership_path(path)
        .with_merkle_layers(Some(2));
    assert!(halo2::debug_mock_prover(&circuit).is_err());
}

fn scalar_to_base_field_local(scalar: pallas::Scalar) -> Fp {
    let mut seed = [0u8; 32];
    seed.copy_from_slice(scalar.to_repr().as_ref());
    let mut rng = ChaCha20Rng::from_seed(seed);
    Fp::random(&mut rng)
}

fn field_from_hash_bytes_local(bytes: &[u8; 32]) -> Fp {
    let mut seed = [0u8; 32];
    seed.copy_from_slice(bytes);
    let mut rng = ChaCha20Rng::from_seed(seed);
    Fp::random(&mut rng)
}

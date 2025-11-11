use curve25519_dalek::{ristretto::RistrettoPoint, scalar::Scalar};
use nazgul_zkp::{
    ring::Ring,
    traits::{SignRef, VerifyRef},
};

#[cfg(all(feature = "halo2", feature = "compat-experimental"))]
use nazgul_zkp::ZkBLSAGCompat;

fn random_point(i: u8) -> RistrettoPoint {
    // keep deterministic filler; no external RNG needed
    let mut seed = [0u8; 64];
    for (idx, b) in seed.iter_mut().enumerate() {
        *b = i.wrapping_add(idx as u8);
    }
    RistrettoPoint::from_uniform_bytes(&seed)
}

fn scalar_from_u64(v: u64) -> Scalar {
    Scalar::from(v)
}

fn ring_with_signer(num_decoys: usize, signer: RistrettoPoint) -> Ring {
    let mut members: Vec<_> = (0..num_decoys as u8).map(random_point).collect();
    members.push(signer);
    Ring::new(members)
}

#[cfg(all(feature = "halo2", feature = "compat-experimental"))]
#[test]
#[ignore = "provable but heavy; run explicitly"]
fn compat_sign_and_verify() {
    if std::env::var_os("NAZGUL_ZKP_ENABLE_COMPAT").is_none() {
        eprintln!("skip compat test: set NAZGUL_ZKP_ENABLE_COMPAT=1 to run");
        return;
    }
    let signer_sk = scalar_from_u64(7);
    let signer_pk = &signer_sk * curve25519_dalek::constants::RISTRETTO_BASEPOINT_TABLE;
    let ring = ring_with_signer(4, signer_pk);
    let sig =
        ZkBLSAGCompat::sign::<sha3::Sha3_512, rand::rngs::OsRng>(signer_sk, &ring, None, b"msg")
            .expect("sign");
    assert!(ZkBLSAGCompat::verify::<sha3::Sha3_512>(
        &sig, &ring, None, b"msg"
    ));
}

use curve25519_dalek::ristretto::RistrettoPoint;
use nazgul_zkp::{
    KeyPair,
    blsag::BLSAG,
    ring::Ring,
    traits::{LinkRef, SignRef, VerifyRef},
};
use rand::rngs::OsRng;
use rand_core::{CryptoRng, RngCore};
use sha3::Sha3_512;

const MESSAGE: &[u8] = b"The owls are not what they seem.";

fn random_point<R: RngCore + CryptoRng>(rng: &mut R) -> RistrettoPoint {
    let mut uniform = [0u8; 64];
    rng.fill_bytes(&mut uniform);
    RistrettoPoint::from_uniform_bytes(&uniform)
}

fn random_ring_with_signer(num_decoys: usize) -> (Ring, curve25519_dalek::scalar::Scalar) {
    let mut rng = OsRng;
    let keypair = KeyPair::generate(&mut rng);
    let mut members: Vec<RistrettoPoint> =
        (0..num_decoys).map(|_| random_point(&mut rng)).collect();
    members.push(*keypair.public());
    (Ring::new(members), *keypair.secret())
}

#[test]
fn sign_and_verify_placeholder() {
    let (ring, signer_secret) = random_ring_with_signer(5);
    let signature = BLSAG::sign::<Sha3_512, OsRng>(signer_secret, &ring, None, MESSAGE)
        .expect("signer in ring");
    assert!(BLSAG::verify::<Sha3_512>(&signature, &ring, None, MESSAGE));
}

#[test]
fn signer_not_in_ring_fails() {
    let mut rng = OsRng;
    let ring_members: Vec<RistrettoPoint> = (0..6).map(|_| random_point(&mut rng)).collect();
    let ring = Ring::new(ring_members);
    let rogue_secret = *KeyPair::generate(&mut rng).secret();
    let result = BLSAG::sign::<Sha3_512, OsRng>(rogue_secret, &ring, None, MESSAGE);
    assert!(matches!(
        result,
        Err(nazgul_zkp::error::SignatureError::SignerNotFound)
    ));
}

#[test]
fn linkability_placeholder() {
    let (ring, signer_secret) = random_ring_with_signer(3);
    let ring2 = ring.clone();
    let sig1 = BLSAG::sign::<Sha3_512, OsRng>(signer_secret, &ring, None, MESSAGE).unwrap();
    let sig2 = BLSAG::sign::<Sha3_512, OsRng>(signer_secret, &ring2, None, b"another").unwrap();
    assert!(BLSAG::link(&sig1, &sig2));
}

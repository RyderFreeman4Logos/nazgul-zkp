use curve25519_dalek::{ristretto::RistrettoPoint, scalar::Scalar};
use nazgul_zkp::{
    blsag::BLSAG,
    error::SignatureError,
    keypair::KeyPair,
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

fn random_scalar<R: RngCore + CryptoRng>(rng: &mut R) -> Scalar {
    let mut wide = [0u8; 64];
    rng.fill_bytes(&mut wide);
    Scalar::from_bytes_mod_order_wide(&wide)
}

fn generate_ring<R: RngCore + CryptoRng>(rng: &mut R, num_decoys: usize) -> Vec<RistrettoPoint> {
    (0..num_decoys).map(|_| random_point(rng)).collect()
}

// ==============
// CORE FUNCTIONALITY TESTS
// ==============

#[test]
fn sign_and_verify_succeeds() {
    let mut csprng = OsRng;
    let (signer_private_key, signer_public_key) = KeyPair::generate(&mut csprng).into_keys();
    let mut public_keys = generate_ring(&mut csprng, 10);
    public_keys.push(signer_public_key);
    let ring = Ring::new(public_keys);

    let signature =
        BLSAG::sign::<Sha3_512, OsRng>(signer_private_key, &ring, None, MESSAGE).unwrap();

    assert!(BLSAG::verify::<Sha3_512>(&signature, &ring, None, MESSAGE));
}

#[test]
fn link_succeeds_for_same_signer() {
    let mut csprng = OsRng;
    let (signer_private_key, signer_public_key) = KeyPair::generate(&mut csprng).into_keys();

    let mut public_keys1 = generate_ring(&mut csprng, 4);
    public_keys1.push(signer_public_key);
    let ring1 = Ring::new(public_keys1);

    let mut public_keys2 = generate_ring(&mut csprng, 4);
    public_keys2.push(signer_public_key);
    let ring2 = Ring::new(public_keys2);

    let signature1 =
        BLSAG::sign::<Sha3_512, OsRng>(signer_private_key, &ring1, None, MESSAGE).unwrap();
    let signature2 =
        BLSAG::sign::<Sha3_512, OsRng>(signer_private_key, &ring2, None, b"msg").unwrap();

    assert!(BLSAG::link(&signature1, &signature2));
}

#[test]
fn link_fails_for_different_signers() {
    let mut csprng = OsRng;

    let (private_key1, public_key1) = KeyPair::generate(&mut csprng).into_keys();
    let mut public_keys1 = generate_ring(&mut csprng, 5);
    public_keys1.push(public_key1);
    let ring1 = Ring::new(public_keys1);
    let signature1 = BLSAG::sign::<Sha3_512, OsRng>(private_key1, &ring1, None, MESSAGE).unwrap();

    let (private_key2, public_key2) = KeyPair::generate(&mut csprng).into_keys();
    let mut public_keys2 = generate_ring(&mut csprng, 5);
    public_keys2.push(public_key2);
    let ring2 = Ring::new(public_keys2);
    let signature2 = BLSAG::sign::<Sha3_512, OsRng>(private_key2, &ring2, None, MESSAGE).unwrap();

    assert!(!BLSAG::link(&signature1, &signature2));
}

// ==============
// FAILURE PATH TESTS
// ==============

#[test]
fn verify_fails_with_wrong_message() {
    let mut csprng = OsRng;
    let (signer_private_key, signer_public_key) = KeyPair::generate(&mut csprng).into_keys();

    let mut public_keys = generate_ring(&mut csprng, 7);
    public_keys.push(signer_public_key);
    let ring = Ring::new(public_keys);

    let signature =
        BLSAG::sign::<Sha3_512, OsRng>(signer_private_key, &ring, None, MESSAGE).unwrap();

    assert!(!BLSAG::verify::<Sha3_512>(
        &signature,
        &ring,
        None,
        b"This is not the message you are looking for.",
    ));
}

// ==============
// SECURITY PROPERTY TESTS
// ==============

#[test]
fn sign_fails_if_signer_not_in_ring() {
    let mut csprng = OsRng;
    let attacker_private_key = random_scalar(&mut csprng);

    let decoys = generate_ring(&mut csprng, 10);
    let ring = Ring::new(decoys);

    let result = BLSAG::sign::<Sha3_512, OsRng>(attacker_private_key, &ring, None, MESSAGE);
    assert!(matches!(result, Err(SignatureError::SignerNotFound)));
}

#[test]
fn verify_succeeds_for_every_ring_member() {
    let mut csprng = OsRng;
    let keypairs: Vec<KeyPair> = (0..5).map(|_| KeyPair::generate(&mut csprng)).collect();
    let public_keys: Vec<RistrettoPoint> = keypairs.iter().map(|kp| *kp.public()).collect();
    let ring = Ring::new(public_keys);

    for keypair in keypairs.iter() {
        let signature =
            BLSAG::sign::<Sha3_512, OsRng>(*keypair.secret(), &ring, None, MESSAGE).unwrap();
        assert!(BLSAG::verify::<Sha3_512>(&signature, &ring, None, MESSAGE));
    }
}

#[test]
fn link_succeeds_for_same_signer_with_different_rings() {
    let mut csprng = OsRng;
    let (signer_private_key, signer_public_key) = KeyPair::generate(&mut csprng).into_keys();

    let mut public_keys1 = generate_ring(&mut csprng, 7);
    public_keys1.push(signer_public_key);
    let ring1 = Ring::new(public_keys1);

    let mut public_keys2 = generate_ring(&mut csprng, 10);
    public_keys2.push(signer_public_key);
    let ring2 = Ring::new(public_keys2);

    let signature1 =
        BLSAG::sign::<Sha3_512, OsRng>(signer_private_key, &ring1, None, b"First message.")
            .unwrap();
    let signature2 =
        BLSAG::sign::<Sha3_512, OsRng>(signer_private_key, &ring2, None, b"Second message.")
            .unwrap();

    assert!(BLSAG::link(&signature1, &signature2));
}

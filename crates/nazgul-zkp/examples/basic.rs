// Basic example: create a ZK-compressed ring signature, verify it, and
// demonstrate linkability by domain.
//
// Run (development-friendly):
//   NAZGUL_ZKP_K=12 cargo run -p nazgul-zkp --features halo2 --example basic
//
// Notes
// - We set `with_merkle_layers(0)` so the circuit passes the root through. This
//   keeps the example fast while exercising the full sign/verify API.

#[cfg(not(feature = "halo2"))]
fn main() {
    eprintln!("This example requires --features halo2");
}

#[cfg(feature = "halo2")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use nazgul_zkp as zk;
    use nazgul_zkp::zk::types::{DomainTag, PublicKey, SigningKey};
    use pasta_curves::pallas;

    // 1) Prepare a small ring deterministically (for reproducibility).
    let signers: Vec<_> = (1..=4)
        .map(|i| SigningKey::from_scalar(pallas::Scalar::from(i as u64)))
        .collect();
    let members: Vec<PublicKey> = signers
        .iter()
        .map(|sk| sk.derive_public_key().expect("valid pk"))
        .collect();

    // 2) Compute a commitment (Merkle root) to the ring membership set.
    let _root = zk::ring_commit(&members)?; // not used directly in this example

    // 3) Sign a message as the member at index 2, within a linkability domain.
    let domain = DomainTag::new(*b"example-domain--");
    let msg = b"hello, zk ring";
    let signer_index = 2usize;
    let ctx = zk::RingSigner::new(signers[signer_index], &members, msg)
        .with_member_index(signer_index)
        .with_domain(domain)
        .with_merkle_layers(0); // keep the example fast
    let sig = zk::ring_sign(ctx)?;

    // 4) Verify the signature (O(1) cost w.r.t ring size).
    zk::ring_verify(&sig, msg)?;
    println!("verify: ok");

    // 5) Linkability: same signer + same domain across different messages link.
    let sig2 = zk::ring_sign(
        zk::RingSigner::new(signers[signer_index], &members, b"another msg")
            .with_member_index(signer_index)
            .with_domain(domain)
            .with_merkle_layers(0),
    )?;
    let linked = zk::ring_link(&sig, &sig2);
    println!("link(same domain) = {}", linked);

    // 6) Domain separation: same signer + different domain DO NOT link.
    let other_domain = DomainTag::new(*b"other-domain-000");
    let sig3 = zk::ring_sign(
        zk::RingSigner::new(signers[signer_index], &members, b"another msg")
            .with_member_index(signer_index)
            .with_domain(other_domain)
            .with_merkle_layers(0),
    )?;
    let linked2 = zk::ring_link(&sig, &sig3);
    println!("link(other domain) = {}", linked2);

    Ok(())
}

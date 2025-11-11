//! ZK-friendly reimplementation of Nazgul's BLSAG interface.
//!
//! The crate mirrors the high-level API of the upstream `nazgul` project while
//! swapping the linear-time verifier with Halo2(IPA)-style constant-size proofs.

pub mod blsag;
pub mod error;
#[cfg(feature = "halo2")]
pub mod halo2;
pub mod keypair;
pub mod ring;
pub mod traits;
pub mod zk;

pub use blsag::BLSAG;
pub use error::SignatureError;
pub use keypair::KeyPair;
pub use ring::{PrecomputedRingData, Ring};
#[cfg(feature = "halo2")]
pub use zk::api::PreparedMembership;
pub use zk::api::ring_link;
#[cfg(all(feature = "halo2", feature = "compat-experimental"))]
pub use zk::compat::ZkBLSAGCompat;
pub use zk::{
    RingCommitment, RingProof, RingSigner, ZkRingSignature, ring_commit, ring_membership_proof,
    ring_membership_verify, ring_sign, ring_verify,
};

//! Components for the upcoming Halo2-based ring signature pipeline.
//!
//! The module is intentionally split into several building blocks so that each
//! piece can be implemented, audited, and tested in isolation:
//!
//! - [`api`] exposes a high-level Rust surface similar to `nazgul`'s bLSAG
//!   helpers.  Downstream callers will be able to switch between the
//!   traditional ring signature and the ZK-compressed variant via traits.
//! - [`types`] defines strongly typed wrappers (ring commitments, link tags,
//!   domains, signing/public keys, etc.) to keep Merkle and circuit code honest.
//! - [`merkle`] will host Sinsemilla/Poseidon-based Merkle helpers that map a
//!   set of membership keys to a transparent commitment.
//! - [`ecc`] will wrap the Halo2 ECC gadgets (Pallas/Jubjub) so that scalar
//!   multiplication/range-check logic stays encapsulated.
//! - [`circuit`] ties everything together inside a Halo2 circuit.  For now it
//!   only exposes placeholder types so we can iterate without breaking the
//!   crate for users who compile without the `halo2` feature.
//!
//! None of the modules contains production-ready logic yet; their role is to
//! provide a clear structure for the upcoming implementation stages.

pub mod api;
pub mod circuit;
pub mod constants;
pub mod ecc;
pub mod merkle;
pub mod types;
pub mod migration;
pub mod compat;

pub use api::{
    RingSigner, ring_commit, ring_membership_proof, ring_membership_verify, ring_sign, ring_verify,
};
pub use types::{LinkTag, RingCommitment, RingProof, ZkRingSignature};

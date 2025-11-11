//! Halo2-based constant-size ring signature (ZK-compressed bLSAG replacement).
//!
//! The module is organized into building blocks that can be audited and tested
//! in isolation:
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
//! Public inputs layout (plonk instances):
//! - `message_digest` (Fp): 32-byte SHA3-256 mapped to field.
//! - `ring_root` (Fp): Merkle root over leaves `Poseidon(x(pk), y(pk))`.
//! - `link_tag` (Fp): `Poseidon(sk_base, domain, 'LTAG')` for domain-scoped linkability.
//!
//! Safety notes:
//! - The circuit binds membership to the same `pk` used in `pk = sk·G`.
//! - Host-side Merkle helpers reject invalid/identity keys under `halo2`.

pub mod api;
pub mod circuit;
#[cfg(all(feature = "halo2", feature = "compat-experimental"))]
pub mod compat;
pub mod constants;
pub mod ecc;
pub mod merkle;
pub mod migration;
pub mod types;

pub use api::{
    RingSigner, ring_commit, ring_membership_proof, ring_membership_verify, ring_sign, ring_verify,
};
pub use types::{LinkTag, RingCommitment, RingProof, ZkRingSignature};

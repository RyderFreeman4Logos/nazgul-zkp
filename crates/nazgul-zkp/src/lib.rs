//! ZK-friendly reimplementation of Nazgul's BLSAG interface.
//!
//! The crate mirrors the high-level API of the upstream `nazgul` project while
//! swapping the linear-time verifier with Halo2(IPA)-style constant-size proofs.

pub mod blsag;
pub mod error;
#[cfg(feature = "halo2_proofs")]
pub mod halo2;
pub mod keypair;
pub mod ring;
pub mod traits;

pub use blsag::BLSAG;
pub use error::SignatureError;
pub use keypair::KeyPair;
pub use ring::{PrecomputedRingData, Ring};

//! Top-level circuit scaffolding used by the Halo2 backend.
//!
//! The file currently only provides stub definitions so that the rest of the
//! crate can reference a `ZkRingCircuit`.  Once the Merkle and ECC gadgets are
//! wired up we will replace the placeholder logic with the actual
//! ConstraintSystem implementation.

#[cfg(feature = "halo2")]
pub struct ZkRingCircuit<'a> {
    pub message_digest: [u8; 32],
    pub link_tag: Option<[u8; 32]>,
    pub witness: Option<&'a [u8]>,
}

#[cfg(feature = "halo2")]
impl<'a> ZkRingCircuit<'a> {
    pub fn new(message_digest: [u8; 32]) -> Self {
        Self {
            message_digest,
            link_tag: None,
            witness: None,
        }
    }
}

#[cfg(not(feature = "halo2"))]
pub struct ZkRingCircuit;

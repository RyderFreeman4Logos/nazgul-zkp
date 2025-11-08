//! Top-level circuit scaffolding used by the Halo2 backend.
//!
//! The file currently only provides stub definitions so that the rest of the
//! crate can reference a `ZkRingCircuit`.  Once the Merkle and ECC gadgets are
//! wired up we will replace the placeholder logic with the actual
//! ConstraintSystem implementation.
//!
//! TODO: Integrate `halo2_gadgets::sinsemilla::merkle` and ECC chips so that
//! this struct directly feeds the Halo2 circuit instead of being an inert
//! container.

#[cfg(feature = "halo2")]
use pasta_curves::Fp;

#[cfg(feature = "halo2")]
#[derive(Clone, Debug)]
pub struct ZkRingCircuit {
    pub message_digest: [u8; 32],
    pub link_tag: Option<[u8; 32]>,
    pub ring_root: [u8; 32],
    pub membership_path: Vec<(Fp, bool)>,
    pub signer_pubkey: Option<[u8; 32]>,
}

#[cfg(feature = "halo2")]
impl ZkRingCircuit {
    pub fn new(message_digest: [u8; 32], ring_root: [u8; 32]) -> Self {
        Self {
            message_digest,
            link_tag: None,
            ring_root,
            membership_path: Vec::new(),
            signer_pubkey: None,
        }
    }

    pub fn with_link_tag(mut self, tag: [u8; 32]) -> Self {
        self.link_tag = Some(tag);
        self
    }

    pub fn with_membership_path(mut self, path: Vec<(Fp, bool)>) -> Self {
        self.membership_path = path;
        self
    }

    pub fn with_signer_pubkey(mut self, pk: [u8; 32]) -> Self {
        self.signer_pubkey = Some(pk);
        self
    }
}

#[cfg(not(feature = "halo2"))]
pub struct ZkRingCircuit;

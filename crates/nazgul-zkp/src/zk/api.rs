use crate::error::ZkRingError;
use crate::zk::merkle::{self, prove_membership, verify_membership};
use crate::zk::types::{
    DomainTag, LinkTag, PublicKey, RingCommitment, RingProof, SigningKey, ZkRingSignature,
};

/// Computes the commitment that represents the current ring membership set.
///
/// The implementation is a placeholder that simply hashes the provided public
/// keys.  It will be replaced by a Halo2-friendly Sinsemilla/Poseidon Merkle
/// tree once the corresponding gadgets are wired up.
pub fn ring_commit(members: &[PublicKey]) -> Result<RingCommitment, ZkRingError> {
    if members.is_empty() {
        return Err(ZkRingError::InvalidInput("ring cannot be empty"));
    }
    Ok(merkle::commit_ring(members))
}

/// Configuration bundle passed to [`ring_sign`].
#[derive(Clone, Debug)]
pub struct RingSigner<'a> {
    pub signing_key: SigningKey,
    pub members: &'a [PublicKey],
    pub member_index: Option<usize>,
    pub domain: Option<DomainTag>,
    pub message: &'a [u8],
}

impl<'a> RingSigner<'a> {
    pub fn new(signing_key: SigningKey, members: &'a [PublicKey], message: &'a [u8]) -> Self {
        Self {
            signing_key,
            members,
            member_index: None,
            domain: None,
            message,
        }
    }

    pub fn with_domain(mut self, domain: DomainTag) -> Self {
        self.domain = Some(domain);
        self
    }

    pub fn with_member_index(mut self, index: usize) -> Self {
        self.member_index = Some(index);
        self
    }
}

#[cfg(feature = "halo2")]
pub fn ring_sign(ctx: RingSigner<'_>) -> Result<ZkRingSignature, ZkRingError> {
    let _ = ctx;
    Err(ZkRingError::Unimplemented("ring_sign"))
}

#[cfg(not(feature = "halo2"))]
pub fn ring_sign(_: RingSigner<'_>) -> Result<ZkRingSignature, ZkRingError> {
    Err(ZkRingError::FeatureDisabled)
}

#[cfg(feature = "halo2")]
pub fn ring_verify(_sig: &ZkRingSignature) -> Result<(), ZkRingError> {
    Err(ZkRingError::Unimplemented("ring_verify"))
}

#[cfg(not(feature = "halo2"))]
pub fn ring_verify(_: &ZkRingSignature) -> Result<(), ZkRingError> {
    Err(ZkRingError::FeatureDisabled)
}

pub fn ring_membership_proof(
    members: &[PublicKey],
    index: usize,
) -> Result<(RingCommitment, RingProof), ZkRingError> {
    prove_membership(members, index)
}

pub fn ring_membership_verify(
    root: &RingCommitment,
    member: &PublicKey,
    proof: &RingProof,
) -> bool {
    verify_membership(root, member, proof)
}

/// Derives the link tag/nullifier for the given signing key and domain.
///
/// The current implementation is a placeholder that simply hashes the key
/// material.  It allows us to prototype the public API before the Halo2 PRF/
/// VRF gadget is wired up.
pub fn derive_link_tag(sk: &SigningKey, domain: Option<DomainTag>) -> LinkTag {
    LinkTag::from_key_material(sk, domain)
}

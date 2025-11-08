use crate::error::ZkRingError;
#[cfg(feature = "halo2")]
use crate::zk::constants::MERKLE_DEPTH;
use crate::zk::merkle::{self, prove_membership, verify_membership};
use crate::zk::types::{
    DomainTag, LinkTag, PublicKey, RingCommitment, RingProof, SigningKey, ZkRingSignature,
};

#[cfg(feature = "halo2")]
use crate::halo2;
#[cfg(feature = "halo2")]
use crate::zk::circuit::ZkRingCircuit;
#[cfg(feature = "halo2")]
use sha3::{Digest, Sha3_256};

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
    let index = ctx
        .member_index
        .ok_or(ZkRingError::InvalidInput("member_index is required"))?;

    let (ring_root, membership_proof) = ring_membership_proof(ctx.members, index)?;

    let mut hasher = Sha3_256::new();
    hasher.update(ctx.message);
    let digest = hasher.finalize();
    let mut message_digest = [0u8; 32];
    message_digest.copy_from_slice(&digest);

    let link_tag = derive_link_tag(&ctx.signing_key, ctx.domain);

    let membership_path = membership_proof.to_field_path_of_depth(MERKLE_DEPTH);
    let circuit = ZkRingCircuit::new(message_digest, *ring_root.as_bytes())
        .with_link_tag(*link_tag.as_bytes())
        .with_signer_pubkey(*ctx.members[index].as_bytes())
        .with_membership_path(membership_path);

    let halo2_proof =
        halo2::prove_witness(&circuit).map_err(|err| ZkRingError::Halo2(err.to_string()))?;

    Ok(ZkRingSignature {
        proof: halo2_proof.bytes,
        ring_root,
        message_digest,
        link_tag: Some(link_tag),
        signer_public_key: Some(ctx.members[index]),
        membership_proof: Some(membership_proof),
    })
}

#[cfg(not(feature = "halo2"))]
pub fn ring_sign(_: RingSigner<'_>) -> Result<ZkRingSignature, ZkRingError> {
    Err(ZkRingError::FeatureDisabled)
}

#[cfg(feature = "halo2")]
pub fn ring_verify(sig: &ZkRingSignature, message: &[u8]) -> Result<(), ZkRingError> {
    let membership = sig
        .membership_proof
        .as_ref()
        .ok_or(ZkRingError::InvalidInput("missing membership proof"))?;
    let signer_pk = sig
        .signer_public_key
        .as_ref()
        .ok_or(ZkRingError::InvalidInput("missing signer public key"))?;
    let link_tag = sig
        .link_tag
        .as_ref()
        .ok_or(ZkRingError::InvalidInput("missing link tag"))?;

    if !ring_membership_verify(&sig.ring_root, signer_pk, membership) {
        return Err(ZkRingError::InvalidInput("invalid membership proof"));
    }

    let mut hasher = Sha3_256::new();
    hasher.update(message);
    let digest = hasher.finalize();
    let mut expected = [0u8; 32];
    expected.copy_from_slice(&digest);
    if expected != sig.message_digest {
        return Err(ZkRingError::InvalidInput("message mismatch"));
    }

    let membership_path = membership.to_field_path_of_depth(MERKLE_DEPTH);
    let circuit = ZkRingCircuit::new(sig.message_digest, *sig.ring_root.as_bytes())
        .with_link_tag(*link_tag.as_bytes())
        .with_signer_pubkey(*signer_pk.as_bytes())
        .with_membership_path(membership_path);

    halo2::verify_witness(
        &circuit,
        &halo2::Proof {
            bytes: sig.proof.clone(),
        },
    )
    .map_err(|err| ZkRingError::Halo2(err.to_string()))
}

#[cfg(not(feature = "halo2"))]
pub fn ring_verify(_: &ZkRingSignature, _: &[u8]) -> Result<(), ZkRingError> {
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

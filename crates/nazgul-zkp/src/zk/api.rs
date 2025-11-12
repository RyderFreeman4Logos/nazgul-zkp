use crate::error::ZkRingError;
#[cfg(feature = "halo2")]
use crate::zk::constants::{MERKLE_DEPTH, merkle_layer_limit};
#[cfg(feature = "halo2")]
use crate::zk::merkle::partial_root;
use crate::zk::merkle::{self, prove_membership, verify_membership};
use crate::zk::types::{
    DomainTag, LinkTag, PublicKey, RingCommitment, RingProof, SigningKey, ZkRingSignature,
};
#[cfg(feature = "halo2")]
use crate::zk::types::{field_from_canonical_bytes, field_from_hash_bytes, scalar_to_base_field};
#[cfg(feature = "halo2")]
use halo2_poseidon::{
    ConstantLength as NativePoseidonLen, Hash as NativePoseidonHash,
    P128Pow5T3 as NativePoseidonSpec,
};
#[cfg(feature = "halo2")]
use pasta_curves::{
    Fp,
    group::{Curve, Group, ff::PrimeField},
    pallas,
};

#[cfg(feature = "halo2")]
use crate::halo2;
#[cfg(feature = "halo2")]
use crate::zk::circuit::ZkRingCircuit;
#[cfg(feature = "halo2")]
use sha3::{Digest, Sha3_256};

/// Computes the commitment (Merkle root) that represents the current ring membership set.
///
/// - Leaf: Poseidon(x(pk), y(pk)) when `halo2` feature is enabled; otherwise
///   SHA3-256 placeholder for non-Halo2 builds.
/// - Internal nodes: Poseidon(left, right).
///
/// The resulting root must be supplied to verifiers as a public input.
pub fn ring_commit(members: &[PublicKey]) -> Result<RingCommitment, ZkRingError> {
    merkle::commit_ring(members)
}

/// Configuration bundle passed to [`ring_sign`].
#[derive(Clone, Debug)]
pub struct RingSigner<'a> {
    pub signing_key: SigningKey,
    pub members: &'a [PublicKey],
    pub member_index: Option<usize>,
    pub domain: Option<DomainTag>,
    pub message: &'a [u8],
    pub merkle_layers: Option<usize>,
}

impl<'a> RingSigner<'a> {
    pub fn new(signing_key: SigningKey, members: &'a [PublicKey], message: &'a [u8]) -> Self {
        Self {
            signing_key,
            members,
            member_index: None,
            domain: None,
            message,
            merkle_layers: None,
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

    /// Overrides the number of Merkle layers enforced in-circuit (0 passes
    /// the provided root through). If not set, falls back to the environment
    /// variable `NAZGUL_ZKP_MERKLE_LAYERS` or the full depth.
    pub fn with_merkle_layers(mut self, layers: usize) -> Self {
        // Clamp to supported depth to avoid accidental oversized settings.
        self.merkle_layers = Some(layers.min(crate::zk::constants::MERKLE_DEPTH));
        self
    }
}

/// Precomputed membership bundle that allows callers to sign without passing the
/// entire ring again. Useful when membership proofs are cached.
#[derive(Clone, Debug)]
pub struct PreparedMembership {
    pub ring_root: RingCommitment,
    pub proof: RingProof,
}

/// Creates a zero-knowledge ring signature. Verification cost is constant in
/// ring size (O(1)).
///
/// Inputs
/// - `signing_key`: Pallas scalar of the signer.
/// - `members`: Pallas public keys of the ring.
/// - `member_index`: position of signer's pk in `members`.
/// - `domain`: optional domain tag controlling linkability scope.
/// - `message`: arbitrary bytes bound to the transcript.
#[cfg(feature = "halo2")]
pub fn ring_sign(ctx: RingSigner<'_>) -> Result<ZkRingSignature, ZkRingError> {
    let index = ctx
        .member_index
        .ok_or(ZkRingError::InvalidInput("member_index is required"))?;

    let signer_scalar = ctx
        .signing_key
        .to_scalar()
        .ok_or(ZkRingError::InvalidInput(
            "signing key is not a Pallas scalar",
        ))?;
    let signer_scalar_base = scalar_to_base_field(signer_scalar);
    let signer_point = ctx.members[index]
        .to_affine()
        .ok_or(ZkRingError::InvalidInput(
            "ring member is not a valid Pallas key",
        ))?;
    let derived_point = (pallas::Point::generator() * signer_scalar).to_affine();
    let derived_pk = PublicKey::from_affine(derived_point);
    if derived_pk != ctx.members[index] {
        return Err(ZkRingError::InvalidInput(
            "signing key does not match the selected ring member",
        ));
    }

    let (ring_root, membership_proof) = ring_membership_proof(ctx.members, index)?;
    let layer_limit = ctx.merkle_layers.or_else(merkle_layer_limit);
    let circuit_root = circuit_ring_root(
        &ctx.members[index],
        &membership_proof,
        &ring_root,
        layer_limit,
    );

    let mut hasher = Sha3_256::new();
    hasher.update(ctx.message);
    let digest = hasher.finalize();
    let mut message_digest = [0u8; 32];
    message_digest.copy_from_slice(&digest);
    let message_field = field_from_hash_bytes(&message_digest);

    let link_tag = derive_link_tag(&ctx.signing_key, ctx.domain);
    let link_value = link_tag.to_field();
    let link_domain = ctx.domain.map(|d| d.to_field()).unwrap_or_else(Fp::zero);

    let membership_path = membership_proof.to_field_path_of_depth(MERKLE_DEPTH);
    #[cfg(feature = "halo2")]
    if std::env::var_os("NAZGUL_ZKP_DEBUG_MOCK").is_some()
        && let Some(limit) = layer_limit
    {
        eprintln!("membership path (limit={limit}):");
        for (level, (sibling, is_right)) in membership_path.iter().enumerate().take(limit) {
            eprintln!(
                "  level {level}: sibling={:?}, is_right={}",
                sibling.to_repr(),
                is_right
            );
        }
    }
    let circuit = ZkRingCircuit::new(message_digest, *circuit_root.as_bytes())
        .with_link_tag_field(link_value)
        .with_signer_point(ctx.members[index], signer_point)
        .with_signer_scalar(signer_scalar)
        .with_signer_scalar_base(signer_scalar_base)
        .with_link_domain(link_domain)
        .with_message_field(message_field)
        .with_membership_path(membership_path)
        .with_merkle_layers(layer_limit);

    let halo2_proof =
        halo2::prove_witness(&circuit).map_err(|err| ZkRingError::Halo2(err.to_string()))?;

    Ok(ZkRingSignature {
        proof: halo2_proof.bytes,
        ring_root,
        message_digest,
        link_tag: Some(link_tag),
        link_domain: ctx.domain,
        signer_public_key: Some(ctx.members[index]),
        membership_proof: Some(membership_proof),
        merkle_layers: layer_limit.map(|v| v as u8),
    })
}

#[cfg(not(feature = "halo2"))]
pub fn ring_sign(_: RingSigner<'_>) -> Result<ZkRingSignature, ZkRingError> {
    Err(ZkRingError::FeatureDisabled)
}

#[cfg(feature = "halo2")]
pub fn ring_sign_with_prepared(
    ctx: RingSigner<'_>,
    prepared: &PreparedMembership,
) -> Result<ZkRingSignature, ZkRingError> {
    // Ensure caller-supplied member_index exists and matches pk/scalar relation.
    let index = ctx
        .member_index
        .ok_or(ZkRingError::InvalidInput("member_index is required"))?;

    // The precomputed membership proof must match the provided ring member.
    if !ring_membership_verify(&prepared.ring_root, &ctx.members[index], &prepared.proof) {
        return Err(ZkRingError::InvalidInput(
            "prepared membership proof does not match ring_root/member",
        ));
    }

    // Reuse the same code path by replacing the membership computation.
    let (signer_scalar, signer_scalar_base, signer_point, derived_pk) = {
        let signer_scalar = ctx
            .signing_key
            .to_scalar()
            .ok_or(ZkRingError::InvalidInput(
                "signing key is not a Pallas scalar",
            ))?;
        let signer_scalar_base = scalar_to_base_field(signer_scalar);
        let signer_point = ctx.members[index]
            .to_affine()
            .ok_or(ZkRingError::InvalidInput(
                "ring member is not a valid Pallas key",
            ))?;
        let derived_point = (pallas::Point::generator() * signer_scalar).to_affine();
        let derived_pk = PublicKey::from_affine(derived_point);
        (signer_scalar, signer_scalar_base, signer_point, derived_pk)
    };
    if derived_pk != ctx.members[index] {
        return Err(ZkRingError::InvalidInput(
            "signing key does not match the selected ring member",
        ));
    }

    let mut hasher = Sha3_256::new();
    hasher.update(ctx.message);
    let digest = hasher.finalize();
    let mut message_digest = [0u8; 32];
    message_digest.copy_from_slice(&digest);
    let message_field = field_from_hash_bytes(&message_digest);

    let link_tag = derive_link_tag(&ctx.signing_key, ctx.domain);
    let link_value = link_tag.to_field();
    let link_domain = ctx.domain.map(|d| d.to_field()).unwrap_or_else(Fp::zero);

    let membership_path = prepared.proof.to_field_path_of_depth(MERKLE_DEPTH);
    let layer_limit = ctx.merkle_layers.or_else(merkle_layer_limit);
    let circuit_root = circuit_ring_root(
        &ctx.members[index],
        &prepared.proof,
        &prepared.ring_root,
        layer_limit,
    );

    let circuit = ZkRingCircuit::new(message_digest, *circuit_root.as_bytes())
        .with_link_tag_field(link_value)
        .with_signer_point(ctx.members[index], signer_point)
        .with_signer_scalar(signer_scalar)
        .with_signer_scalar_base(signer_scalar_base)
        .with_link_domain(link_domain)
        .with_message_field(message_field)
        .with_membership_path(membership_path)
        .with_merkle_layers(layer_limit);

    let halo2_proof =
        halo2::prove_witness(&circuit).map_err(|err| ZkRingError::Halo2(err.to_string()))?;

    Ok(ZkRingSignature {
        proof: halo2_proof.bytes,
        ring_root: prepared.ring_root,
        message_digest,
        link_tag: Some(link_tag),
        link_domain: ctx.domain,
        signer_public_key: Some(ctx.members[index]),
        membership_proof: Some(prepared.proof.clone()),
        merkle_layers: layer_limit.map(|v| v as u8),
    })
}

#[cfg(not(feature = "halo2"))]
pub fn ring_sign_with_prepared(
    _: RingSigner<'_>,
    _: &PreparedMembership,
) -> Result<ZkRingSignature, ZkRingError> {
    Err(ZkRingError::FeatureDisabled)
}

/// Verifies a zero-knowledge ring signature with constant-size Halo2 proof.
///
/// The verifier checks:
/// - Merkle inclusion from `leaf = Poseidon(x(pk), y(pk))` to `ring_root`.
/// - ECC relation `pk = sk·G` over Pallas.
/// - Link relation `link_tag = Poseidon(sk_base, domain)`.
#[cfg(feature = "halo2")]
pub fn ring_verify(sig: &ZkRingSignature, message: &[u8]) -> Result<(), ZkRingError> {
    let link_tag = sig
        .link_tag
        .as_ref()
        .ok_or(ZkRingError::InvalidInput("missing link tag"))?;

    let mut hasher = Sha3_256::new();
    hasher.update(message);
    let digest = hasher.finalize();
    let mut expected = [0u8; 32];
    expected.copy_from_slice(&digest);
    if expected != sig.message_digest {
        return Err(ZkRingError::InvalidInput("message mismatch"));
    }

    let membership = sig
        .membership_proof
        .as_ref()
        .ok_or(ZkRingError::InvalidInput("missing membership proof"))?;
    let signer_pk = sig
        .signer_public_key
        .as_ref()
        .ok_or(ZkRingError::InvalidInput("missing signer public key"))?;

    if !ring_membership_verify(&sig.ring_root, signer_pk, membership) {
        return Err(ZkRingError::InvalidInput("invalid membership proof"));
    }

    let layer_limit = sig
        .merkle_layers
        .map(|v| v as usize)
        .or_else(merkle_layer_limit);
    let circuit_root = circuit_ring_root(signer_pk, membership, &sig.ring_root, layer_limit);

    let message_fp = field_from_hash_bytes(&sig.message_digest);
    let root_fp = field_from_canonical_bytes(circuit_root.as_bytes());
    let tag_fp = field_from_canonical_bytes(link_tag.as_bytes());

    halo2::verify_public_inputs_with_layers(
        message_fp,
        root_fp,
        tag_fp,
        &halo2::Proof {
            bytes: sig.proof.clone(),
        },
        layer_limit,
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

/// Prepares a membership proof bundle for reuse when signing multiple messages
/// with the same ring/member. This is a thin convenience wrapper over
/// `ring_membership_proof`.
#[cfg(feature = "halo2")]
pub fn ring_membership_prepare(
    members: &[PublicKey],
    index: usize,
) -> Result<PreparedMembership, ZkRingError> {
    let (root, proof) = ring_membership_proof(members, index)?;
    Ok(PreparedMembership {
        ring_root: root,
        proof,
    })
}

/// Derives the link tag/nullifier for the given signing key and domain.
#[cfg(feature = "halo2")]
pub fn derive_link_tag(sk: &SigningKey, domain: Option<DomainTag>) -> LinkTag {
    if let Some(scalar) = sk.to_scalar() {
        let scalar_base = scalar_to_base_field(scalar);
        let domain_field = domain.map(|d| d.to_field()).unwrap_or_else(Fp::zero);
        return LinkTag::from_field(poseidon_link_value(scalar_base, domain_field));
    }
    LinkTag::from_key_material(sk, domain)
}

/// Returns true if two ZK signatures link under the same domain.
pub fn ring_link(a: &ZkRingSignature, b: &ZkRingSignature) -> bool {
    match (a.link_tag, b.link_tag, a.link_domain, b.link_domain) {
        (Some(ta), Some(tb), Some(da), Some(db)) if da == db => ta.as_bytes() == tb.as_bytes(),
        _ => false,
    }
}

/// Derives the link tag/nullifier for the given signing key and domain.
#[cfg(not(feature = "halo2"))]
pub fn derive_link_tag(sk: &SigningKey, domain: Option<DomainTag>) -> LinkTag {
    LinkTag::from_key_material(sk, domain)
}

#[cfg(feature = "halo2")]
fn circuit_ring_root(
    member: &PublicKey,
    proof: &RingProof,
    actual: &RingCommitment,
    limit: Option<usize>,
) -> RingCommitment {
    if let Some(limit) = limit
        && limit < MERKLE_DEPTH
    {
        let fp = partial_root(member, proof, limit);
        return RingCommitment::from_bytes(fp.to_repr());
    }
    *actual
}

#[cfg(feature = "halo2")]
fn poseidon_link_value(scalar_base: Fp, domain: Fp) -> Fp {
    // Include a fixed domain-separator constant to avoid cross-protocol tag collisions.
    let sep = Fp::from(0x4C_54_41_47u64); // "LTAG"
    NativePoseidonHash::<Fp, NativePoseidonSpec, NativePoseidonLen<3>, 3, 2>::init().hash([
        scalar_base,
        domain,
        sep,
    ])
}

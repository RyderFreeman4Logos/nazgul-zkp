use sha3::{Digest, Sha3_256};

#[cfg(feature = "halo2")]
use pasta_curves::{
    Fp,
    group::{
        Curve, Group, GroupEncoding,
        ff::{Field, PrimeField},
    },
    pallas,
};
#[cfg(feature = "halo2")]
use rand_chacha::ChaCha20Rng;
#[cfg(feature = "halo2")]
use rand_core::SeedableRng;

/// Fixed-size wrapper around a compressed public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PublicKey([u8; 32]);

impl PublicKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[cfg(feature = "halo2")]
    pub fn from_affine(point: pallas::Affine) -> Self {
        Self(point.to_bytes())
    }

    #[cfg(feature = "halo2")]
    pub fn to_affine(&self) -> Option<pallas::Affine> {
        pallas::Affine::from_bytes(self.as_bytes()).into()
    }
}

/// Wrapper around a secret scalar.  In the final design this will represent a
/// Pallas/Jubjub scalar that feeds the Halo2 ECC gadget.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigningKey([u8; 32]);

impl SigningKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[cfg(feature = "halo2")]
    pub fn from_scalar(scalar: pallas::Scalar) -> Self {
        Self(scalar.to_repr())
    }

    #[cfg(feature = "halo2")]
    pub fn to_scalar(&self) -> Option<pallas::Scalar> {
        pallas::Scalar::from_repr(self.0).into()
    }

    #[cfg(feature = "halo2")]
    pub fn derive_public_key(&self) -> Option<PublicKey> {
        self.to_scalar().map(|scalar| {
            let point = (pallas::Point::generator() * scalar).to_affine();
            PublicKey::from_affine(point)
        })
    }
}

/// Optional domain separation tag that governs whether two signatures are
/// linkable.  Keeping it short and fixed-size simplifies hashing for now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DomainTag([u8; 16]);

impl DomainTag {
    pub fn new(tag: [u8; 16]) -> Self {
        Self(tag)
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    #[cfg(feature = "halo2")]
    pub fn to_field(&self) -> Fp {
        let mut bytes = [0u8; 32];
        bytes[..16].copy_from_slice(&self.0);
        field_from_canonical_bytes(&bytes)
    }
}

/// Commitment to the ring membership set (e.g., a Merkle root).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RingCommitment([u8; 32]);

impl RingCommitment {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn zero() -> Self {
        Self([0u8; 32])
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Nullifier / link tag emitted by the ZK proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LinkTag([u8; 32]);

impl LinkTag {
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[cfg(feature = "halo2")]
    pub fn from_field(value: Fp) -> Self {
        Self(value.to_repr())
    }

    #[cfg(feature = "halo2")]
    pub fn to_field(&self) -> Fp {
        field_from_canonical_bytes(&self.0)
    }

    pub fn from_key_material(sk: &SigningKey, domain: Option<DomainTag>) -> Self {
        let mut hasher = Sha3_256::new();
        hasher.update(sk.as_bytes());
        if let Some(tag) = domain {
            hasher.update(tag.as_bytes());
        }
        let digest = hasher.finalize();
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&digest);
        Self(bytes)
    }
}

/// Serialized Halo2 proof plus metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZkRingSignature {
    pub proof: Vec<u8>,
    pub ring_root: RingCommitment,
    pub message_digest: [u8; 32],
    pub link_tag: Option<LinkTag>,
    pub link_domain: Option<DomainTag>,
    pub signer_public_key: Option<PublicKey>,
    pub membership_proof: Option<RingProof>,
}

impl ZkRingSignature {
    pub fn empty() -> Self {
        Self {
            proof: Vec::new(),
            ring_root: RingCommitment::zero(),
            message_digest: [0u8; 32],
            link_tag: None,
            link_domain: None,
            signer_public_key: None,
            membership_proof: None,
        }
    }
}

impl Default for ZkRingSignature {
    fn default() -> Self {
        Self::empty()
    }
}

/// Merkle authentication path for a ring member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RingProof {
    pub(crate) leaf_index: usize,
    pub(crate) siblings: Vec<[u8; 32]>,
    pub(crate) path_len: usize,
}

impl RingProof {
    pub fn new(leaf_index: usize, siblings: Vec<[u8; 32]>) -> Self {
        let path_len = siblings.len();
        Self {
            leaf_index,
            siblings,
            path_len,
        }
    }

    pub fn with_path_len(leaf_index: usize, siblings: Vec<[u8; 32]>, path_len: usize) -> Self {
        Self {
            leaf_index,
            siblings,
            path_len,
        }
    }

    pub fn leaf_index(&self) -> usize {
        self.leaf_index
    }

    pub fn siblings(&self) -> &[[u8; 32]] {
        &self.siblings
    }

    pub fn path_len(&self) -> usize {
        self.path_len
    }

    #[cfg(feature = "halo2")]
    pub fn to_field_path_of_depth(&self, depth: usize) -> Vec<(Fp, bool)> {
        let siblings = self.field_siblings_of_depth(depth);
        siblings
            .into_iter()
            .enumerate()
            .map(|(level, sibling)| {
                let is_right = (self.leaf_index >> level) & 1 == 1;
                (sibling, is_right)
            })
            .collect()
    }

    #[cfg(feature = "halo2")]
    pub fn field_siblings_of_depth(&self, depth: usize) -> Vec<Fp> {
        let mut siblings = Vec::with_capacity(depth);
        for level in 0..depth {
            let value = if level < self.siblings.len() {
                field_from_canonical_bytes(&self.siblings[level])
            } else {
                Fp::ZERO
            };
            siblings.push(value);
        }
        siblings
    }
}

#[cfg(feature = "halo2")]
pub(crate) fn field_from_hash_bytes(bytes: &[u8; 32]) -> Fp {
    let mut seed = [0u8; 32];
    seed.copy_from_slice(bytes);
    let mut rng = ChaCha20Rng::from_seed(seed);
    Fp::random(&mut rng)
}

#[cfg(feature = "halo2")]
pub(crate) fn field_from_canonical_bytes(bytes: &[u8; 32]) -> Fp {
    let mut repr = <Fp as PrimeField>::Repr::default();
    repr.copy_from_slice(bytes);
    Fp::from_repr(repr).unwrap_or_else(|| Fp::ZERO)
}

#[cfg(feature = "halo2")]
pub(crate) fn scalar_to_base_field(scalar: pallas::Scalar) -> Fp {
    let repr = scalar.to_repr();
    field_from_hash_bytes(repr.as_ref().try_into().expect("scalar repr size"))
}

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

use crate::error::ZkRingError;
use crate::traits::Derivable;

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

impl Derivable for SigningKey {
    fn derive_child<Hash>(&self, derivation_data: &[u8]) -> Self
    where
        Hash: Digest<OutputSize = sha3::digest::generic_array::typenum::U64> + Clone + Default,
    {
        // Deterministic child: seed = SHA3(secret || data), then sample scalar via ChaCha20Rng.
        let mut hasher = Hash::default();
        hasher.update(self.as_bytes());
        hasher.update(derivation_data);
        let wide = hasher.finalize();
        let mut seed = [0u8; 32];
        // Fold the 64-byte digest into 32-byte seed by XOR halves (keeps determinism, reduces deps).
        for i in 0..32 {
            seed[i] = wide[i] ^ wide[i + 32];
        }
        #[cfg(feature = "halo2")]
        {
            let mut rng = ChaCha20Rng::from_seed(seed);
            let child = pallas::Scalar::random(&mut rng);
            SigningKey::from_scalar(child)
        }
        #[cfg(not(feature = "halo2"))]
        {
            // Fallback: directly return hashed seed as bytes; caller cannot use ECC without halo2.
            SigningKey::from_bytes(seed)
        }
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
    pub merkle_layers: Option<u8>,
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
            merkle_layers: None,
        }
    }
}

impl Default for ZkRingSignature {
    fn default() -> Self {
        Self::empty()
    }
}

impl ZkRingSignature {
    /// Serialize the signature into a compact, self-describing binary.
    ///
    /// Layout (little-endian):
    /// - 1 byte: version (=1)
    /// - 4 bytes: proof_len
    /// - N bytes: proof
    /// - 32 bytes: ring_root
    /// - 32 bytes: message_digest
    /// - 1 byte: has_link_tag; [32] if 1
    /// - 1 byte: has_domain; [16] if 1
    /// - 1 byte: has_signer_pk; [32] if 1
    /// - 1 byte: has_membership; if 1 then RingProof encoding follows
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            1 + 4 + self.proof.len() + 32 + 32 + 1 + 32 + 1 + 16 + 1 + 32 + 1 + 64,
        );
        out.push(1u8);
        out.extend_from_slice(&(self.proof.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.proof);
        out.extend_from_slice(self.ring_root.as_bytes());
        out.extend_from_slice(&self.message_digest);
        match self.link_tag {
            Some(tag) => {
                out.push(1);
                out.extend_from_slice(tag.as_bytes());
            }
            None => out.push(0),
        }
        match self.link_domain {
            Some(tag) => {
                out.push(1);
                out.extend_from_slice(tag.as_bytes());
            }
            None => out.push(0),
        }
        match self.signer_public_key {
            Some(pk) => {
                out.push(1);
                out.extend_from_slice(pk.as_bytes());
            }
            None => out.push(0),
        }
        match &self.membership_proof {
            Some(proof) => {
                out.push(1);
                proof.encode_into(&mut out);
            }
            None => out.push(0),
        }
        // merkle_layers as Option<u8>
        match self.merkle_layers {
            Some(v) => {
                out.push(1);
                out.push(v);
            }
            None => out.push(0),
        }
        out
    }

    /// Deserialize a signature produced by `to_bytes`.
    pub fn from_bytes(mut input: &[u8]) -> Result<Self, ZkRingError> {
        fn take<'a>(buf: &mut &'a [u8], n: usize) -> Result<&'a [u8], ZkRingError> {
            if buf.len() < n {
                return Err(ZkRingError::Encoding("truncated"));
            }
            let (head, tail) = buf.split_at(n);
            *buf = tail;
            Ok(head)
        }

        let v = *take(&mut input, 1)?
            .first()
            .ok_or(ZkRingError::Encoding("truncated"))?;
        if v != 1 {
            return Err(ZkRingError::Encoding("unsupported version"));
        }
        let plen = {
            let mut n = [0u8; 4];
            n.copy_from_slice(take(&mut input, 4)?);
            u32::from_le_bytes(n) as usize
        };
        let proof = take(&mut input, plen)?.to_vec();
        let root = {
            let mut b = [0u8; 32];
            b.copy_from_slice(take(&mut input, 32)?);
            RingCommitment::from_bytes(b)
        };
        let message_digest = {
            let mut b = [0u8; 32];
            b.copy_from_slice(take(&mut input, 32)?);
            b
        };

        let link_tag = match *take(&mut input, 1)?.first().unwrap() {
            1 => {
                let mut b = [0u8; 32];
                b.copy_from_slice(take(&mut input, 32)?);
                Some(LinkTag::new(b))
            }
            0 => None,
            _ => return Err(ZkRingError::Encoding("invalid bool")),
        };
        let link_domain = match *take(&mut input, 1)?.first().unwrap() {
            1 => {
                let mut b = [0u8; 16];
                b.copy_from_slice(take(&mut input, 16)?);
                Some(DomainTag::new(b))
            }
            0 => None,
            _ => return Err(ZkRingError::Encoding("invalid bool")),
        };
        let signer_public_key = match *take(&mut input, 1)?.first().unwrap() {
            1 => {
                let mut b = [0u8; 32];
                b.copy_from_slice(take(&mut input, 32)?);
                Some(PublicKey::from_bytes(b))
            }
            0 => None,
            _ => return Err(ZkRingError::Encoding("invalid bool")),
        };
        let membership_proof = match *take(&mut input, 1)?.first().unwrap() {
            1 => Some(RingProof::decode_from(&mut input)?),
            0 => None,
            _ => return Err(ZkRingError::Encoding("invalid bool")),
        };
        let merkle_layers = match *take(&mut input, 1)?.first().unwrap() {
            1 => {
                let v = *take(&mut input, 1)?.first().unwrap();
                Some(v)
            }
            0 => None,
            _ => return Err(ZkRingError::Encoding("invalid bool")),
        };

        Ok(Self {
            proof,
            ring_root: root,
            message_digest,
            link_tag,
            link_domain,
            signer_public_key,
            membership_proof,
            merkle_layers,
        })
    }

    /// Encode as Base58 for text transports.
    pub fn to_base58(&self) -> String {
        bs58::encode(self.to_bytes()).into_string()
    }

    /// Decode from Base58 produced by `to_base58`.
    pub fn from_base58(input: &str) -> Result<Self, ZkRingError> {
        let bytes = bs58::decode(input)
            .into_vec()
            .map_err(|_| ZkRingError::Encoding("invalid base58"))?;
        Self::from_bytes(&bytes)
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

impl RingProof {
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.leaf_index as u32).to_le_bytes());
        out.extend_from_slice(&(self.path_len as u32).to_le_bytes());
        out.extend_from_slice(&(self.siblings.len() as u32).to_le_bytes());
        for s in &self.siblings {
            out.extend_from_slice(s);
        }
    }

    pub fn decode_from(input: &mut &[u8]) -> Result<Self, ZkRingError> {
        fn take<'a>(buf: &mut &'a [u8], n: usize) -> Result<&'a [u8], ZkRingError> {
            if buf.len() < n {
                return Err(ZkRingError::Encoding("truncated"));
            }
            let (head, tail) = buf.split_at(n);
            *buf = tail;
            Ok(head)
        }
        let u32_of = |buf: &mut &[u8]| -> Result<u32, ZkRingError> {
            let mut n = [0u8; 4];
            n.copy_from_slice(take(buf, 4)?);
            Ok(u32::from_le_bytes(n))
        };
        let leaf_index = u32_of(input)? as usize;
        let path_len = u32_of(input)? as usize;
        let sib_len = u32_of(input)? as usize;
        let mut siblings = Vec::with_capacity(sib_len);
        for _ in 0..sib_len {
            let mut b = [0u8; 32];
            b.copy_from_slice(take(input, 32)?);
            siblings.push(b);
        }
        Ok(Self {
            leaf_index,
            siblings,
            path_len,
        })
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

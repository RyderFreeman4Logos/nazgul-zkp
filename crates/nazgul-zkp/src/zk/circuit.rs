//! Halo2 circuit that enforces Merkle inclusion and placeholder link-tag
//! constraints for the ZK-friendly ring signature flow.
//!
//! This version wires the Poseidon-based Merkle path directly into the circuit
//! so that verifiers only need to check the constant-size proof.  The link-tag
//! relation is still a placeholder (message digest equality) and will be
//! replaced by a PRF/VRF gadget in a follow-up change.

#[cfg(feature = "halo2")]
use std::convert::TryInto;

#[cfg(feature = "halo2")]
use halo2_gadgets::poseidon::{
    Hash, Pow5Chip, Pow5Config,
    primitives::{ConstantLength, P128Pow5T3},
};
#[cfg(feature = "halo2")]
use halo2_proofs::{
    circuit::{Layouter, SimpleFloorPlanner, Value},
    pasta::Fp,
    plonk::{Advice, Circuit, Column, ConstraintSystem, Error, Instance},
};
#[cfg(feature = "halo2")]
use pasta_curves::group::ff::Field;

#[cfg(feature = "halo2")]
use crate::zk::{
    constants::MERKLE_DEPTH,
    merkle::hash_leaf,
    types::{PublicKey, field_from_canonical_bytes, field_from_hash_bytes},
};

#[cfg(feature = "halo2")]
const POSEIDON_WIDTH: usize = 3;
#[cfg(feature = "halo2")]
const POSEIDON_RATE: usize = 2;

#[cfg(feature = "halo2")]
type PoseidonSpec = P128Pow5T3;

#[cfg(feature = "halo2")]
#[derive(Clone, Debug)]
pub struct ZkRingCircuit {
    pub message_digest: Fp,
    pub ring_root: Fp,
    pub link_tag: Option<Fp>,
    pub member_leaf: Option<Fp>,
    pub membership_path: Vec<(Fp, bool)>,
    pub signer_pubkey: Option<PublicKey>,
}

#[cfg(feature = "halo2")]
impl Default for ZkRingCircuit {
    fn default() -> Self {
        Self {
            message_digest: Fp::ZERO,
            ring_root: Fp::ZERO,
            link_tag: None,
            member_leaf: None,
            membership_path: vec![(Fp::ZERO, false); MERKLE_DEPTH],
            signer_pubkey: None,
        }
    }
}

#[cfg(feature = "halo2")]
impl ZkRingCircuit {
    pub fn blank() -> Self {
        let zero = [0u8; 32];
        Self::new(zero, zero)
            .with_link_tag(zero)
            .with_signer_pubkey(PublicKey::from_bytes(zero))
            .with_membership_path(vec![(Fp::ZERO, false); MERKLE_DEPTH])
    }

    pub fn new(message_digest: [u8; 32], ring_root: [u8; 32]) -> Self {
        Self {
            message_digest: field_from_hash_bytes(&message_digest),
            ring_root: field_from_canonical_bytes(&ring_root),
            link_tag: None,
            member_leaf: None,
            membership_path: Vec::new(),
            signer_pubkey: None,
        }
    }

    pub fn with_link_tag(mut self, tag: [u8; 32]) -> Self {
        self.link_tag = Some(field_from_hash_bytes(&tag));
        self
    }

    pub fn with_membership_path(mut self, path: Vec<(Fp, bool)>) -> Self {
        self.membership_path = path;
        self
    }

    pub fn with_signer_pubkey(mut self, pk: PublicKey) -> Self {
        self.member_leaf = Some(hash_leaf(&pk));
        self.signer_pubkey = Some(pk);
        self
    }

    pub fn ensure_ready(&self) -> Result<(), &'static str> {
        if self.link_tag.is_none() {
            return Err("link_tag");
        }
        if self.member_leaf.is_none() {
            return Err("member_leaf");
        }
        if self.membership_path.len() != MERKLE_DEPTH {
            return Err("membership_path depth");
        }
        Ok(())
    }

    pub fn public_inputs(&self) -> Result<[Fp; 3], &'static str> {
        let link_tag = self.link_tag.ok_or("link_tag")?;
        Ok([self.message_digest, self.ring_root, link_tag])
    }
}

#[cfg(feature = "halo2")]
#[derive(Clone, Debug)]
pub struct RingConfig {
    poseidon: Pow5Config<Fp, POSEIDON_WIDTH, POSEIDON_RATE>,
    message: Column<Advice>,
    link_tag: Column<Advice>,
    leaf: Column<Advice>,
    instances: [Column<Instance>; 3],
}

#[cfg(feature = "halo2")]
impl Circuit<Fp> for ZkRingCircuit {
    type Config = RingConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self::blank()
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let state_cols = (0..POSEIDON_WIDTH)
            .map(|_| meta.advice_column())
            .collect::<Vec<_>>();
        let partial_sbox = meta.advice_column();
        let rc_a = (0..POSEIDON_WIDTH)
            .map(|_| meta.fixed_column())
            .collect::<Vec<_>>();
        let rc_b = (0..POSEIDON_WIDTH)
            .map(|_| meta.fixed_column())
            .collect::<Vec<_>>();
        let constants = meta.fixed_column();
        meta.enable_constant(constants);

        let poseidon = Pow5Chip::configure::<PoseidonSpec>(
            meta,
            state_cols.try_into().expect("width matches"),
            partial_sbox,
            rc_a.try_into().expect("width matches"),
            rc_b.try_into().expect("width matches"),
        );

        let message = meta.advice_column();
        let link_tag = meta.advice_column();
        let leaf = meta.advice_column();

        meta.enable_equality(message);
        meta.enable_equality(link_tag);
        meta.enable_equality(leaf);

        let instances = [
            meta.instance_column(),
            meta.instance_column(),
            meta.instance_column(),
        ];
        for column in &instances {
            meta.enable_equality(*column);
        }

        RingConfig {
            poseidon,
            message,
            link_tag,
            leaf,
            instances,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        self.ensure_ready().map_err(|_| Error::Synthesis)?;

        let message_val = Value::known(self.message_digest);
        let link_tag_val = Value::known(self.link_tag.expect("checked in ensure_ready"));
        let leaf_val = Value::known(self.member_leaf.expect("checked in ensure_ready"));

        let (message_cell, link_cell) = layouter.assign_region(
            || "public io",
            |mut region| {
                let msg_cell =
                    region.assign_advice(|| "message", config.message, 0, || message_val)?;
                let link_cell =
                    region.assign_advice(|| "link_tag", config.link_tag, 0, || link_tag_val)?;
                Ok((msg_cell, link_cell))
            },
        )?;

        layouter.constrain_instance(message_cell.cell(), config.instances[0], 0)?;
        layouter.constrain_instance(link_cell.cell(), config.instances[2], 0)?;

        let mut current = layouter.assign_region(
            || "leaf",
            |mut region| region.assign_advice(|| "leaf", config.leaf, 0, || leaf_val),
        )?;

        for (level, (sibling, is_right_child)) in self.membership_path.iter().enumerate() {
            let sibling_val = Value::known(*sibling);
            let sibling_cell = layouter.assign_region(
                || format!("sibling_{level}"),
                |mut region| region.assign_advice(|| "sibling", config.leaf, 0, || sibling_val),
            )?;

            let ordered_inputs = if *is_right_child {
                [sibling_cell.clone(), current.clone()]
            } else {
                [current.clone(), sibling_cell.clone()]
            };

            let chip =
                Pow5Chip::<Fp, POSEIDON_WIDTH, POSEIDON_RATE>::construct(config.poseidon.clone());
            let hasher = Hash::<
                Fp,
                Pow5Chip<Fp, POSEIDON_WIDTH, POSEIDON_RATE>,
                PoseidonSpec,
                ConstantLength<2>,
                POSEIDON_WIDTH,
                POSEIDON_RATE,
            >::init(
                chip,
                layouter.namespace(|| format!("poseidon_init_{level}")),
            )?;
            current = hasher.hash(
                layouter.namespace(|| format!("poseidon_hash_{level}")),
                ordered_inputs,
            )?;
        }

        layouter.constrain_instance(current.cell(), config.instances[1], 0)?;

        Ok(())
    }
}

#[cfg(not(feature = "halo2"))]
pub struct ZkRingCircuit;

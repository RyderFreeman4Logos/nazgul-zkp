//! Halo2 helper circuit ensuring the deterministic link tag matches the
//! message digest published with the signature.
//!
//! TODO:
//! - Replace this placeholder "message == link_tag" circuit with the full
//!   ZK-ring design described in AGENTS.md: include Merkle inclusion, ECC
//!   knowledge, and link-tag computation.
//! - Accept a `ZkRingCircuit` witness bundle instead of the current
//!   `message`/`link_tag` scalars once the actual circuit logic is ported.

use halo2_proofs::{
    circuit::{AssignedCell, Layouter, SimpleFloorPlanner, Value},
    pasta::{EqAffine, Fp},
    plonk::{self, Circuit, ConstraintSystem, Error, Selector, SingleVerifier},
    poly::{Rotation, commitment::Params},
    transcript::{Blake2bRead, Blake2bWrite, Challenge255},
};

use crate::zk::circuit::ZkRingCircuit;
use crate::zk::constants::MERKLE_DEPTH;
use crate::zk::types::field_from_bytes;
use rand::rngs::OsRng;
use thiserror::Error;

const K: u32 = 4;

/// Halo2 proof bytes attached to each signature when the feature flag is enabled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    pub(crate) bytes: Vec<u8>,
}

#[derive(Debug, Error)]
pub enum Halo2Error {
    #[error("failed to generate halo2 parameters: {0}")]
    Keygen(String),
    #[error("failed to create halo2 proof: {0}")]
    Proving(String),
    #[error("failed to verify halo2 proof: {0}")]
    Verification(String),
    #[error("missing witness data: {0}")]
    MissingWitness(&'static str),
}

#[derive(Clone, Debug, Default)]
struct LinkCircuit {
    message: Value<Fp>,
    link_tag: Value<Fp>,
}

#[derive(Clone, Debug)]
struct RingCircuit {
    message: Fp,
    link_tag: Fp,
}

#[derive(Clone, Debug)]
struct LinkConfig {
    message: plonk::Column<plonk::Advice>,
    link_tag: plonk::Column<plonk::Advice>,
    instance: plonk::Column<plonk::Instance>,
    selector: Selector,
}

impl Circuit<Fp> for LinkCircuit {
    type Config = LinkConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self::default()
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let message = meta.advice_column();
        let link_tag = meta.advice_column();
        let instance = meta.instance_column();
        let selector = meta.selector();

        meta.enable_equality(message);
        meta.enable_equality(link_tag);
        meta.enable_equality(instance);

        meta.create_gate("message == link_tag", |meta| {
            let s = meta.query_selector(selector);
            let msg = meta.query_advice(message, Rotation::cur());
            let tag = meta.query_advice(link_tag, Rotation::cur());
            vec![s * (msg - tag)]
        });

        LinkConfig {
            message,
            link_tag,
            instance,
            selector,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        let (msg_cell, tag_cell): (AssignedCell<Fp, Fp>, AssignedCell<Fp, Fp>) = layouter
            .assign_region(
                || "assign witnesses",
                |mut region| {
                    config.selector.enable(&mut region, 0)?;
                    let msg_cell =
                        region.assign_advice(|| "message", config.message, 0, || self.message)?;
                    let tag_cell = region.assign_advice(
                        || "link_tag",
                        config.link_tag,
                        0,
                        || self.link_tag,
                    )?;
                    Ok((msg_cell, tag_cell))
                },
            )?;

        layouter.constrain_instance(msg_cell.cell(), config.instance, 0)?;
        layouter.constrain_instance(tag_cell.cell(), config.instance, 1)?;
        Ok(())
    }
}

impl LinkCircuit {
    fn new(message: Fp, link_tag: Fp) -> Self {
        Self {
            message: Value::known(message),
            link_tag: Value::known(link_tag),
        }
    }
}

impl RingCircuit {
    fn from_witness(witness: &ZkRingCircuit) -> Result<Self, Halo2Error> {
        let link_tag = witness
            .link_tag
            .ok_or(Halo2Error::MissingWitness("link_tag"))?;
        Ok(Self {
            message: field_from_bytes(&witness.message_digest),
            link_tag: field_from_bytes(&link_tag),
        })
    }
}

fn params() -> Result<Params<EqAffine>, Halo2Error> {
    Ok(Params::<EqAffine>::new(K))
}

fn instances(message: Fp, link_tag: Fp) -> Vec<Vec<Fp>> {
    vec![vec![message, link_tag]]
}

pub fn prove_link_tag(message: Fp, link_tag: Fp) -> Result<Proof, Halo2Error> {
    prove_ring_circuit(RingCircuit { message, link_tag })
}

pub fn prove_witness(inputs: &ZkRingCircuit) -> Result<Proof, Halo2Error> {
    if inputs.membership_path.len() != MERKLE_DEPTH {
        return Err(Halo2Error::MissingWitness("membership_path depth"));
    }
    let circuit = RingCircuit::from_witness(inputs)?;
    prove_ring_circuit(circuit)
}

pub fn verify_witness(inputs: &ZkRingCircuit, proof: &Proof) -> Result<(), Halo2Error> {
    if inputs.membership_path.len() != MERKLE_DEPTH {
        return Err(Halo2Error::MissingWitness("membership_path depth"));
    }
    let circuit = RingCircuit::from_witness(inputs)?;
    verify_ring_circuit(circuit, proof)
}

fn prove_ring_circuit(circuit: RingCircuit) -> Result<Proof, Halo2Error> {
    let params = params()?;
    let vk = plonk::keygen_vk(&params, &LinkCircuit::default())
        .map_err(|err| Halo2Error::Keygen(err.to_string()))?;
    let pk = plonk::keygen_pk(&params, vk, &LinkCircuit::default())
        .map_err(|err| Halo2Error::Keygen(err.to_string()))?;

    let message = circuit.message;
    let link_tag = circuit.link_tag;
    let instances = instances(message, link_tag);
    let instance_refs: Vec<&[Fp]> = instances.iter().map(|col| col.as_slice()).collect();
    let instance_slices = [instance_refs.as_slice()];

    let mut transcript = Blake2bWrite::<_, EqAffine, Challenge255<EqAffine>>::init(vec![]);
    let mut rng = OsRng;
    plonk::create_proof::<EqAffine, Challenge255<EqAffine>, _, _, _>(
        &params,
        &pk,
        &[LinkCircuit::new(message, link_tag)],
        &instance_slices,
        &mut rng,
        &mut transcript,
    )
    .map_err(|err| Halo2Error::Proving(err.to_string()))?;

    Ok(Proof {
        bytes: transcript.finalize(),
    })
}

fn verify_ring_circuit(circuit: RingCircuit, proof: &Proof) -> Result<(), Halo2Error> {
    let params = params()?;
    let vk = plonk::keygen_vk(&params, &LinkCircuit::default())
        .map_err(|err| Halo2Error::Keygen(err.to_string()))?;

    let message = circuit.message;
    let link_tag = circuit.link_tag;
    let instances = instances(message, link_tag);
    let instance_refs: Vec<&[Fp]> = instances.iter().map(|col| col.as_slice()).collect();
    let instance_slices = [instance_refs.as_slice()];
    let mut transcript = Blake2bRead::<_, EqAffine, Challenge255<EqAffine>>::init(&proof.bytes[..]);

    plonk::verify_proof::<EqAffine, Challenge255<EqAffine>, _, _>(
        &params,
        &vk,
        SingleVerifier::new(&params),
        &instance_slices,
        &mut transcript,
    )
    .map_err(|err| Halo2Error::Verification(err.to_string()))
}

pub fn verify_link_tag(message: Fp, link_tag: Fp, proof: &Proof) -> Result<(), Halo2Error> {
    verify_ring_circuit(RingCircuit { message, link_tag }, proof)
}

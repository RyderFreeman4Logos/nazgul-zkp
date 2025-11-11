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
use halo2_gadgets::{
    ecc::{FixedPoint, NonIdentityPoint, ScalarFixed},
    poseidon::{
        Hash, Pow5Chip, Pow5Config,
        primitives::{ConstantLength, P128Pow5T3},
    },
    utilities::lookup_range_check::LookupRangeCheckConfig,
};
#[cfg(feature = "halo2")]
use halo2_proofs::arithmetic::CurveAffine;
#[cfg(feature = "halo2")]
use halo2_proofs::{
    circuit::{AssignedCell, Layouter, SimpleFloorPlanner, Value},
    pasta::Fp,
    plonk::{
        Advice, Circuit, Column, ConstraintSystem, Constraints, Error, Expression, Instance,
        Selector,
    },
    poly::Rotation,
};
#[cfg(feature = "halo2")]
use pasta_curves::{
    group::{
        ff::{Field, PrimeField},
        prime::PrimeCurveAffine,
    },
    pallas,
};

#[cfg(feature = "halo2")]
use crate::zk::{
    constants::{MERKLE_DEPTH, merkle_layer_limit},
    ecc::{RingEccChip, RingEccConfig, RingFullWidth},
    merkle::hash_leaf,
    types::{PublicKey, field_from_canonical_bytes, field_from_hash_bytes},
};
#[cfg(feature = "halo2")]
use std::env;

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
    pub merkle_layers: Option<usize>,
    pub signer_point: Option<pallas::Affine>,
    pub signer_scalar: Option<pallas::Scalar>,
    pub signer_scalar_base: Option<Fp>,
    pub link_domain: Option<Fp>,
    pub message_field: Option<Fp>,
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
            merkle_layers: None,
            signer_point: None,
            signer_scalar: None,
            signer_scalar_base: None,
            link_domain: None,
            message_field: None,
        }
    }
}

#[cfg(feature = "halo2")]
impl ZkRingCircuit {
    pub fn blank() -> Self {
        Self::blank_with_layers(merkle_layer_limit())
    }

    pub fn blank_with_layers(layers: Option<usize>) -> Self {
        let zero = [0u8; 32];
        let default_point = pallas::Affine::generator();
        Self::new(zero, zero)
            .with_link_tag(zero)
            .with_signer_point(PublicKey::from_affine(default_point), default_point)
            .with_signer_scalar(pallas::Scalar::ONE)
            .with_signer_scalar_base(Fp::ZERO)
            .with_link_domain(Fp::ZERO)
            .with_message_field(Fp::ZERO)
            .with_membership_path(vec![(Fp::ZERO, false); MERKLE_DEPTH])
            .with_merkle_layers(layers)
    }

    pub fn new(message_digest: [u8; 32], ring_root: [u8; 32]) -> Self {
        let message_field = field_from_hash_bytes(&message_digest);
        Self {
            message_digest: field_from_hash_bytes(&message_digest),
            ring_root: field_from_canonical_bytes(&ring_root),
            link_tag: None,
            member_leaf: None,
            membership_path: Vec::new(),
            signer_pubkey: None,
            merkle_layers: None,
            signer_point: None,
            signer_scalar: None,
            signer_scalar_base: None,
            link_domain: None,
            message_field: Some(message_field),
        }
    }

    pub fn with_link_tag(mut self, tag: [u8; 32]) -> Self {
        self.link_tag = Some(field_from_hash_bytes(&tag));
        self
    }

    pub fn with_link_tag_field(mut self, value: Fp) -> Self {
        self.link_tag = Some(value);
        self
    }

    pub fn with_membership_path(mut self, path: Vec<(Fp, bool)>) -> Self {
        self.membership_path = path;
        self
    }

    pub fn with_signer_pubkey(self, pk: PublicKey) -> Self {
        if let Some(point) = pk.to_affine() {
            self.with_signer_point(pk, point)
        } else {
            self
        }
    }

    pub fn with_signer_point(mut self, pk: PublicKey, point: pallas::Affine) -> Self {
        self.member_leaf = Some(hash_leaf(&pk));
        self.signer_pubkey = Some(pk);
        self.signer_point = Some(point);
        self
    }

    pub fn with_signer_scalar(mut self, scalar: pallas::Scalar) -> Self {
        self.signer_scalar = Some(scalar);
        self
    }

    pub fn with_signer_scalar_base(mut self, scalar_base: Fp) -> Self {
        self.signer_scalar_base = Some(scalar_base);
        self
    }

    pub fn with_link_domain(mut self, domain: Fp) -> Self {
        self.link_domain = Some(domain);
        self
    }

    pub fn with_message_field(mut self, value: Fp) -> Self {
        self.message_field = Some(value);
        self
    }

    pub fn with_merkle_layers(mut self, layers: Option<usize>) -> Self {
        self.merkle_layers = layers;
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
        if self.signer_point.is_none() {
            return Err("signer_point");
        }
        if self.signer_scalar.is_none() {
            return Err("signer_scalar");
        }
        if self.signer_scalar_base.is_none() {
            return Err("signer_scalar_base");
        }
        if self.link_domain.is_none() {
            return Err("link_domain");
        }
        if self.message_field.is_none() {
            return Err("message_field");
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
    path_current: Column<Advice>,
    path_sibling: Column<Advice>,
    swap_left: Column<Advice>,
    swap_right: Column<Advice>,
    direction: Column<Advice>,
    swap_selector: Selector,
    link_scalar: Column<Advice>,
    link_domain: Column<Advice>,
    #[allow(dead_code)]
    link_message: Column<Advice>,
    ecc: RingEccConfig,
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
        let link_scalar = meta.advice_column();
        let link_domain = meta.advice_column();
        let link_message = meta.advice_column();
        let ecc_advices = [
            meta.advice_column(),
            meta.advice_column(),
            meta.advice_column(),
            meta.advice_column(),
            meta.advice_column(),
            meta.advice_column(),
            meta.advice_column(),
            meta.advice_column(),
            meta.advice_column(),
            meta.advice_column(),
        ];
        let ecc_lagrange = [
            meta.fixed_column(),
            meta.fixed_column(),
            meta.fixed_column(),
            meta.fixed_column(),
            meta.fixed_column(),
            meta.fixed_column(),
            meta.fixed_column(),
            meta.fixed_column(),
        ];
        let ecc_lookup = meta.lookup_table_column();
        let range_check = LookupRangeCheckConfig::configure(meta, ecc_advices[9], ecc_lookup);
        let ecc = RingEccChip::configure(meta, ecc_advices, ecc_lagrange, range_check);
        let path_current = meta.advice_column();
        let path_sibling = meta.advice_column();
        let swap_left = meta.advice_column();
        let swap_right = meta.advice_column();
        let direction = meta.advice_column();
        let swap_selector = meta.selector();

        meta.enable_equality(message);
        meta.enable_equality(link_tag);
        meta.enable_equality(leaf);
        meta.enable_equality(link_scalar);
        meta.enable_equality(link_domain);
        meta.enable_equality(link_message);
        meta.enable_equality(path_current);
        meta.enable_equality(path_sibling);
        meta.enable_equality(swap_left);
        meta.enable_equality(swap_right);
        meta.enable_equality(direction);

        meta.create_gate("merkle path swap", |meta| {
            let s = meta.query_selector(swap_selector);
            let dir = meta.query_advice(direction, Rotation::cur());
            let current = meta.query_advice(path_current, Rotation::cur());
            let sibling = meta.query_advice(path_sibling, Rotation::cur());
            let left = meta.query_advice(swap_left, Rotation::cur());
            let right = meta.query_advice(swap_right, Rotation::cur());
            let one = Expression::Constant(Fp::ONE);
            let diff = sibling.clone() - current.clone();

            Constraints::with_selector(
                s,
                vec![
                    left - current.clone() - dir.clone() * diff.clone(),
                    right - sibling.clone() - dir.clone() * (current - sibling.clone()),
                    dir.clone() * (dir - one),
                ],
            )
        });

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
            path_current,
            path_sibling,
            swap_left,
            swap_right,
            direction,
            swap_selector,
            link_scalar,
            link_domain,
            link_message,
            ecc,
            instances,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        self.ensure_ready().map_err(|_| Error::Synthesis)?;
        let mode = circuit_mode();

        let message_val = Value::known(self.message_digest);
        let link_tag_val = Value::known(self.link_tag.expect("checked in ensure_ready"));
        // Compute Merkle leaf inside the circuit as Poseidon(x, y) of the signer's affine
        // coordinates to bind membership to the same point used in the ECC relation.
        let signer_affine = self.signer_point.expect("checked in ensure_ready");
        let coords = signer_affine.coordinates().unwrap();
        let x_val = Value::known(*coords.x());
        let y_val = Value::known(*coords.y());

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

        let merkle_layers = self.merkle_layers.unwrap_or(MERKLE_DEPTH);

        eprintln!(
            "circuit synth: mode={mode:?}, merkle_layers={}",
            merkle_layers
        );

        // Hash (x,y) with Poseidon to obtain the leaf.
        let (x_cell, y_cell) = layouter.assign_region(
            || "pk coords",
            |mut region| {
                let x = region.assign_advice(|| "x", config.leaf, 0, || x_val)?;
                let y = region.assign_advice(|| "y", config.leaf, 1, || y_val)?;
                Ok((x, y))
            },
        )?;
        let poseidon_chip =
            Pow5Chip::<Fp, POSEIDON_WIDTH, POSEIDON_RATE>::construct(config.poseidon.clone());
        let poseidon_hasher =
            Hash::<
                Fp,
                Pow5Chip<Fp, POSEIDON_WIDTH, POSEIDON_RATE>,
                PoseidonSpec,
                ConstantLength<2>,
                POSEIDON_WIDTH,
                POSEIDON_RATE,
            >::init(poseidon_chip, layouter.namespace(|| "poseidon_leaf_init"))?;
        let leaf_cell = poseidon_hasher.hash(
            layouter.namespace(|| "poseidon_leaf"),
            [x_cell.clone(), y_cell.clone()],
        )?;

        let mut current = match mode {
            CircuitMode::Placeholder => layouter.assign_region(
                || "placeholder root",
                |mut region| {
                    region.assign_advice(|| "root", config.leaf, 0, || Value::known(self.ring_root))
                },
            )?,
            CircuitMode::Full if merkle_layers == 0 => layouter.assign_region(
                || "root passthrough",
                |mut region| {
                    region.assign_advice(|| "root", config.leaf, 0, || Value::known(self.ring_root))
                },
            )?,
            CircuitMode::Full => leaf_cell,
        };

        if matches!(mode, CircuitMode::Full) && merkle_layers > 0 {
            let max_layers = merkle_layers;
            for (level, (sibling, is_right_child)) in
                self.membership_path.iter().enumerate().take(max_layers)
            {
                eprintln!("  merkle layer {level} / {max_layers}");

                let dir_fp = if *is_right_child { Fp::ONE } else { Fp::ZERO };
                let dir_val = Value::known(dir_fp);
                let sibling_val = Value::known(*sibling);
                let current_val = current.value().map(|v| *v);
                let left_val = current_val + dir_val * (sibling_val - current_val);
                let right_val = sibling_val + dir_val * (current_val - sibling_val);

                let (left_cell, right_cell) = layouter.assign_region(
                    || format!("path_layer_{level}"),
                    |mut region| {
                        config.swap_selector.enable(&mut region, 0)?;

                        let current_copy = region.assign_advice(
                            || "current_copy",
                            config.path_current,
                            0,
                            || current_val,
                        )?;
                        region.constrain_equal(current_copy.cell(), current.cell())?;

                        region.assign_advice(
                            || "sibling_value",
                            config.path_sibling,
                            0,
                            || sibling_val,
                        )?;
                        region.assign_advice(
                            || "direction_value",
                            config.direction,
                            0,
                            || dir_val,
                        )?;
                        let left_cell = region.assign_advice(
                            || "swap_left",
                            config.swap_left,
                            0,
                            || left_val,
                        )?;
                        let right_cell = region.assign_advice(
                            || "swap_right",
                            config.swap_right,
                            0,
                            || right_val,
                        )?;

                        Ok((left_cell, right_cell))
                    },
                )?;

                let ordered_inputs = [left_cell.clone(), right_cell.clone()];

                let chip = Pow5Chip::<Fp, POSEIDON_WIDTH, POSEIDON_RATE>::construct(
                    config.poseidon.clone(),
                );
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
        }

        if env::var_os("NAZGUL_ZKP_DEBUG_MOCK").is_some() {
            current.value().map(|current_value| {
                eprintln!(
                    "final current={:?}, target_root={:?}",
                    current_value.to_repr(),
                    self.ring_root.to_repr()
                );
                current_value
            });
        }

        if matches!(mode, CircuitMode::Full) {
            self.enforce_public_key_relation(&config, &mut layouter)?;
        }
        self.enforce_link_tag_relation(&config, &mut layouter, &link_cell)?;

        layouter.constrain_instance(current.cell(), config.instances[1], 0)?;

        Ok(())
    }
}

#[cfg(not(feature = "halo2"))]
pub struct ZkRingCircuit;

#[cfg(feature = "halo2")]
impl ZkRingCircuit {
    fn enforce_public_key_relation(
        &self,
        config: &RingConfig,
        layouter: &mut impl Layouter<Fp>,
    ) -> Result<(), Error> {
        let scalar = Value::known(self.signer_scalar.expect("checked in ensure_ready"));
        let point = Value::known(self.signer_point.expect("checked in ensure_ready"));

        let ecc_chip = RingEccChip::construct(config.ecc.clone());
        let signer_point = NonIdentityPoint::new(
            ecc_chip.clone(),
            layouter.namespace(|| "ecc_signer_point"),
            point,
        )?;
        let fixed_base = FixedPoint::from_inner(ecc_chip.clone(), RingFullWidth);
        let scalar_fixed = ScalarFixed::new(
            ecc_chip.clone(),
            layouter.namespace(|| "ecc_signer_scalar"),
            scalar,
        )?;
        let (derived_point, _) = fixed_base.mul(layouter.namespace(|| "ecc_mul"), scalar_fixed)?;
        signer_point.constrain_equal(layouter.namespace(|| "ecc_pk_constraint"), &derived_point)
    }

    fn enforce_link_tag_relation(
        &self,
        config: &RingConfig,
        layouter: &mut impl Layouter<Fp>,
        link_cell: &AssignedCell<Fp, Fp>,
    ) -> Result<(), Error> {
        let scalar_base = Value::known(self.signer_scalar_base.expect("checked in ensure_ready"));
        let domain_value = Value::known(self.link_domain.expect("checked in ensure_ready"));

        let (scalar_cell, domain_cell, sep_cell) = layouter.assign_region(
            || "link_prf_inputs",
            |mut region| {
                let scalar = region.assign_advice(
                    || "scalar_base",
                    config.link_scalar,
                    0,
                    || scalar_base,
                )?;
                let domain = region.assign_advice(
                    || "link_domain",
                    config.link_domain,
                    0,
                    || domain_value,
                )?;
                // Domain separator constant to avoid cross-protocol collisions.
                let sep = region.assign_advice(
                    || "link_sep",
                    config.link_message,
                    0,
                    || Value::known(Fp::from(0x4C_54_41_47u64)), // "LTAG"
                )?;
                Ok((scalar, domain, sep))
            },
        )?;

        let chip =
            Pow5Chip::<Fp, POSEIDON_WIDTH, POSEIDON_RATE>::construct(config.poseidon.clone());
        let hasher = Hash::<
            Fp,
            Pow5Chip<Fp, POSEIDON_WIDTH, POSEIDON_RATE>,
            PoseidonSpec,
            ConstantLength<3>,
            POSEIDON_WIDTH,
            POSEIDON_RATE,
        >::init(chip, layouter.namespace(|| "link_poseidon_init"))?;
        let derived = hasher.hash(
            layouter.namespace(|| "link_poseidon_hash"),
            [scalar_cell, domain_cell, sep_cell],
        )?;
        layouter.assign_region(
            || "link_tag equality",
            |mut region| region.constrain_equal(derived.cell(), link_cell.cell()),
        )
    }
}

#[cfg(feature = "halo2")]
fn circuit_mode() -> CircuitMode {
    if env::var_os("NAZGUL_ZKP_PLACEHOLDER").is_some()
        || env::var_os("NAZGUL_ZKP_DISABLE_MERKLE").is_some()
    {
        CircuitMode::Placeholder
    } else {
        CircuitMode::Full
    }
}

#[cfg(feature = "halo2")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CircuitMode {
    Full,
    Placeholder,
}

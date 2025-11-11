//! ECC helpers that wrap Halo2's Pallas gadget configuration.
//!
//! The circuit only needs variable-base scalar multiplication for now, but the
//! underlying chip still expects the fixed-base tables that the Orchard gadgets
//! use.  We therefore mirror the lightweight fixed-point definitions from
//! `halo2_gadgets`' test suite and populate them lazily at runtime.

#[cfg(feature = "halo2")]
use halo2_gadgets::ecc::{
    FixedPoints,
    chip::{
        BaseFieldElem, EccChip, EccConfig, FixedPoint, FullScalar, ShortScalar,
        constants::{H, NUM_WINDOWS, NUM_WINDOWS_SHORT, find_zs_and_us},
    },
};
#[cfg(feature = "halo2")]
use once_cell::sync::Lazy;
#[cfg(feature = "halo2")]
use pasta_curves::{
    group::{ff::PrimeField, prime::PrimeCurveAffine},
    pallas,
};

#[cfg(feature = "halo2")]
/// Type alias used by the circuit config.
pub type RingEccConfig = EccConfig<RingFixedBases>;
#[cfg(feature = "halo2")]
/// Convenience alias for constructing chips.
pub type RingEccChip = EccChip<RingFixedBases>;

#[cfg(not(feature = "halo2"))]
#[derive(Clone, Debug, Default)]
pub struct RingEccConfig;
#[cfg(not(feature = "halo2"))]
pub type RingEccChip = ();

#[cfg(feature = "halo2")]
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct RingFixedBases;

#[cfg(feature = "halo2")]
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct RingFullWidth;

#[cfg(feature = "halo2")]
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct RingBaseField;

#[cfg(feature = "halo2")]
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct RingShortScalar;

#[cfg(not(feature = "halo2"))]
#[derive(Debug, Clone, Eq, PartialEq, Default)]
pub struct RingFixedBases;
#[cfg(not(feature = "halo2"))]
pub type RingFullWidth = ();
#[cfg(not(feature = "halo2"))]
pub type RingBaseField = ();
#[cfg(not(feature = "halo2"))]
pub type RingShortScalar = ();

#[cfg(feature = "halo2")]
static GENERATOR: Lazy<pallas::Affine> = Lazy::new(pallas::Affine::generator);
#[cfg(feature = "halo2")]
static FULL_WINDOWS: Lazy<Vec<(u64, [pallas::Base; H])>> = Lazy::new(|| {
    find_zs_and_us(*GENERATOR, NUM_WINDOWS).expect("precompute full-width windows for Pallas")
});
#[cfg(feature = "halo2")]
static SHORT_WINDOWS: Lazy<Vec<(u64, [pallas::Base; H])>> = Lazy::new(|| {
    find_zs_and_us(*GENERATOR, NUM_WINDOWS_SHORT).expect("precompute short windows for Pallas")
});

#[cfg(feature = "halo2")]
fn convert_us(us: &[pallas::Base; H]) -> [[u8; 32]; H] {
    let mut out = [[0u8; 32]; H];
    for (idx, value) in us.iter().enumerate() {
        out[idx] = value.to_repr();
    }
    out
}

#[cfg(feature = "halo2")]
impl FixedPoint<pallas::Affine> for RingFullWidth {
    type FixedScalarKind = FullScalar;

    fn generator(&self) -> pallas::Affine {
        *GENERATOR
    }

    fn u(&self) -> Vec<[[u8; 32]; H]> {
        FULL_WINDOWS.iter().map(|(_, us)| convert_us(us)).collect()
    }

    fn z(&self) -> Vec<u64> {
        FULL_WINDOWS.iter().map(|(z, _)| *z).collect()
    }
}

#[cfg(feature = "halo2")]
impl FixedPoint<pallas::Affine> for RingBaseField {
    type FixedScalarKind = BaseFieldElem;

    fn generator(&self) -> pallas::Affine {
        *GENERATOR
    }

    fn u(&self) -> Vec<[[u8; 32]; H]> {
        FULL_WINDOWS.iter().map(|(_, us)| convert_us(us)).collect()
    }

    fn z(&self) -> Vec<u64> {
        FULL_WINDOWS.iter().map(|(z, _)| *z).collect()
    }
}

#[cfg(feature = "halo2")]
impl FixedPoint<pallas::Affine> for RingShortScalar {
    type FixedScalarKind = ShortScalar;

    fn generator(&self) -> pallas::Affine {
        *GENERATOR
    }

    fn u(&self) -> Vec<[[u8; 32]; H]> {
        SHORT_WINDOWS.iter().map(|(_, us)| convert_us(us)).collect()
    }

    fn z(&self) -> Vec<u64> {
        SHORT_WINDOWS.iter().map(|(z, _)| *z).collect()
    }
}

#[cfg(feature = "halo2")]
impl FixedPoints<pallas::Affine> for RingFixedBases {
    type FullScalar = RingFullWidth;
    type ShortScalar = RingShortScalar;
    type Base = RingBaseField;
}

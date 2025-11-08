//! Placeholder module for future Halo2 ECC gadget wrappers.
//!
//! The real implementation will wrap `halo2_gadgets::ecc::EccChip` so that we
//! can enforce `pk = sk · G` and related relations inside the circuit.  For the
//! moment we only provide lightweight structs to keep the rest of the crate
//! compiling.

#[derive(Debug, Clone, Copy)]
pub struct EccConfig;

impl EccConfig {
    pub fn new() -> Self {
        Self
    }
}

impl Default for EccConfig {
    fn default() -> Self {
        Self::new()
    }
}

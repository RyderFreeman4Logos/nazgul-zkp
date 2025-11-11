pub const MERKLE_DEPTH: usize = 32;

#[cfg(feature = "halo2")]
pub(crate) fn merkle_layer_limit() -> Option<usize> {
    std::env::var("NAZGUL_ZKP_MERKLE_LAYERS")
        .ok()
        .and_then(|value| value.parse().ok())
        .map(|value: usize| value.min(MERKLE_DEPTH))
}

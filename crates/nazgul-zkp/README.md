# nazgul-zkp

Halo2(IPA)-based, constant-size ring signature that replaces classical bLSAG verification. It binds membership to the same public key used in `pk = sk·G`, supports domain-scoped linkability via a `link_tag`, and keeps verification cost O(1) w.r.t. ring size.

## Quick Start

- Fast suite (no proofs):
  - `cargo xtask fast`
- Heavy suite with MockProver (recommended for CI jobs that can afford longer runs):
  - `cargo xtask mock`
- End-to-end proof generation (slow; health-check only):
  - `cargo xtask proof`

These presets normalize environment and avoid accidental long runs. Internally, heavy tests are gated behind `NAZGUL_ZKP_RUN_PROOF` so that `cargo test -- --ignored` stays fast by default.

## Public Inputs (Plonk instances)

- `message_digest` (Fp): 32-byte SHA3-256 mapped to field
- `ring_root` (Fp): Merkle root over leaves `Poseidon(x(pk), y(pk))`
- `link_tag` (Fp): `Poseidon(sk_base, domain, 'LTAG')` (domain-scoped linkability)

## Safety Notes

- Membership leaf is computed from the same `pk` constrained by `pk = sk·G` inside the circuit.
- Host-side helpers reject invalid/identity public keys under the `halo2` feature.

## Features

- `halo2` (default off): enables Halo2 circuit, gadgets and multicore proving (`halo2_proofs/multicore`).
- `compat-experimental`: experimental Ristretto→Pallas adapter for drop-in Sign/Verify/Link API.

## Environment Variables (advanced)

- `NAZGUL_ZKP_RUN_PROOF=1` — enables heavy tests (otherwise they are skipped quickly)
- `NAZGUL_ZKP_K` — circuit size (default: 18); use 12–14 for development
- `NAZGUL_ZKP_MERKLE_LAYERS` — limit enforced layers (0 = passthrough root)
- `NAZGUL_ZKP_DEBUG_MOCK=1` — extra logging for troubleshooting
- `RAYON_NUM_THREADS` — control parallelism under multicore proving

## Production Notes

- Verification is O(1) in ring size (constant-size proof). Public inputs are `(message_digest, ring_root, link_tag)`.
- Proving time depends on `k` and gadget costs; it does not grow with ring size. Use parameter caching (target/halo2-cache/) and multicore to reduce latency. Benchmark on your target hardware and pick `k` accordingly (e.g., 18/20).

//! Halo2 plumbing for the ZK-friendly ring signature circuit.
//!
//! The helper exposes thin wrappers around Halo2 key generation, proof creation
//! and verification so that the rest of the crate does not have to touch Halo2
//! internals directly. Heavyweight proving parameters are cached under
//! `target/halo2-cache/` to keep repeated test runs fast.

use halo2_proofs::{
    dev::MockProver,
    pasta::{EqAffine, Fp},
    plonk::{self, ProvingKey, SingleVerifier, VerifyingKey},
    poly::commitment::Params,
    transcript::{Blake2bRead, Blake2bWrite, Challenge255},
};
use once_cell::sync::OnceCell;
use rand::rngs::OsRng;
use std::{
    env,
    fs::{self, File},
    io::{self, BufReader, BufWriter},
    path::{Path, PathBuf},
};
use thiserror::Error;

use crate::zk::circuit::ZkRingCircuit;

const DEFAULT_K: u32 = 18;
const CACHE_FILENAME: &str = "params.bin";

static PARAMS: OnceCell<Params<EqAffine>> = OnceCell::new();
static VERIFYING_KEY: OnceCell<VerifyingKey<EqAffine>> = OnceCell::new();
static PROVING_KEY: OnceCell<ProvingKey<EqAffine>> = OnceCell::new();
static K_VALUE: OnceCell<u32> = OnceCell::new();

fn configured_k() -> u32 {
    *K_VALUE.get_or_init(|| {
        env::var("NAZGUL_ZKP_K")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(DEFAULT_K)
    })
}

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
    #[error("cache io error: {0}")]
    CacheIo(String),
}

fn cache_dir() -> PathBuf {
    let target_dir = env::var("CARGO_TARGET_DIR").unwrap_or_else(|_| "target".to_string());
    PathBuf::from(target_dir)
        .join("halo2-cache")
        .join(format!("k{}", configured_k()))
}

fn params_path() -> PathBuf {
    cache_dir().join(CACHE_FILENAME)
}

fn read_cached_params(path: &Path) -> Result<Option<Params<EqAffine>>, Halo2Error> {
    match File::open(path) {
        Ok(file) => {
            let mut reader = BufReader::new(file);
            Params::read(&mut reader)
                .map(Some)
                .map_err(|err| Halo2Error::CacheIo(err.to_string()))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(Halo2Error::CacheIo(err.to_string())),
    }
}

fn write_cached_params(path: &Path, params: &Params<EqAffine>) -> Result<(), Halo2Error> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| Halo2Error::CacheIo(err.to_string()))?;
    }
    let file = File::create(path).map_err(|err| Halo2Error::CacheIo(err.to_string()))?;
    let mut writer = BufWriter::new(file);
    params
        .write(&mut writer)
        .map_err(|err| Halo2Error::CacheIo(err.to_string()))
}

fn params() -> Result<&'static Params<EqAffine>, Halo2Error> {
    PARAMS.get_or_try_init(|| {
        let path = params_path();
        match read_cached_params(&path)? {
            Some(params) => Ok(params),
            None => {
                let params = Params::<EqAffine>::new(configured_k());
                write_cached_params(&path, &params)?;
                Ok(params)
            }
        }
    })
}

fn verifying_key() -> Result<&'static VerifyingKey<EqAffine>, Halo2Error> {
    VERIFYING_KEY.get_or_try_init(|| {
        let params = params()?;
        let blank = ZkRingCircuit::blank();
        plonk::keygen_vk(params, &blank).map_err(|err| Halo2Error::Keygen(err.to_string()))
    })
}

fn proving_key() -> Result<&'static ProvingKey<EqAffine>, Halo2Error> {
    PROVING_KEY.get_or_try_init(|| {
        let params = params()?;
        let vk = verifying_key()?.clone();
        let blank = ZkRingCircuit::blank();
        plonk::keygen_pk(params, vk, &blank).map_err(|err| Halo2Error::Keygen(err.to_string()))
    })
}

fn public_instances(inputs: [Fp; 3]) -> Vec<Vec<Fp>> {
    inputs.into_iter().map(|value| vec![value]).collect()
}

pub fn debug_mock_prover(circuit: &ZkRingCircuit) -> Result<(), Halo2Error> {
    let instances = public_instances(
        circuit
            .public_inputs()
            .map_err(Halo2Error::MissingWitness)?,
    );
    let prover = MockProver::run(configured_k(), &circuit.clone(), instances)
        .map_err(|err| Halo2Error::Proving(err.to_string()))?;
    prover
        .verify()
        .map_err(|err| Halo2Error::Proving(format!("{err:?}")))
}

pub fn prove_witness(circuit: &ZkRingCircuit) -> Result<Proof, Halo2Error> {
    let prepared = circuit.clone();
    prepared
        .ensure_ready()
        .map_err(Halo2Error::MissingWitness)?;

    if env::var_os("NAZGUL_ZKP_DEBUG_MOCK").is_some()
        && let Err(err) = debug_mock_prover(&prepared)
    {
        eprintln!("mock prover failure: {err}");
    }

    let params = params()?;
    let pk = proving_key()?;

    let instances = public_instances(
        prepared
            .public_inputs()
            .map_err(Halo2Error::MissingWitness)?,
    );
    let instance_refs: Vec<&[Fp]> = instances.iter().map(|col| col.as_slice()).collect();
    let instance_slices = [instance_refs.as_slice()];

    let mut transcript = Blake2bWrite::<_, EqAffine, Challenge255<EqAffine>>::init(vec![]);
    let mut rng = OsRng;
    plonk::create_proof::<EqAffine, Challenge255<EqAffine>, _, _, _>(
        params,
        pk,
        std::slice::from_ref(&prepared),
        &instance_slices,
        &mut rng,
        &mut transcript,
    )
    .map_err(|err| Halo2Error::Proving(err.to_string()))?;

    let proof = Proof {
        bytes: transcript.finalize(),
    };

    if env::var_os("NAZGUL_ZKP_DEBUG_MOCK").is_some() {
        if let Ok([msg, root, tag]) = prepared.public_inputs() {
            if let Err(err) = verify_public_inputs(msg, root, tag, &proof) {
                eprintln!("self-verify failure: {err}");
            }
        }
    }

    Ok(proof)
}

pub fn verify_public_inputs(
    message: Fp,
    ring_root: Fp,
    link_tag: Fp,
    proof: &Proof,
) -> Result<(), Halo2Error> {
    let params = params()?;
    let vk = verifying_key()?;

    let instances = public_instances([message, ring_root, link_tag]);
    let instance_refs: Vec<&[Fp]> = instances.iter().map(|col| col.as_slice()).collect();
    let instance_slices = [instance_refs.as_slice()];
    let mut transcript = Blake2bRead::<_, EqAffine, Challenge255<EqAffine>>::init(&proof.bytes[..]);

    plonk::verify_proof::<EqAffine, Challenge255<EqAffine>, _, _>(
        params,
        vk,
        SingleVerifier::new(params),
        &instance_slices,
        &mut transcript,
    )
    .map_err(|err| Halo2Error::Verification(err.to_string()))
}

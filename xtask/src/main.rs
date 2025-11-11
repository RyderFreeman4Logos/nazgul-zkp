use std::env;
use std::process::{Command, ExitCode};

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let task = args.next().unwrap_or_else(|| "help".to_string());
    let code = match task.as_str() {
        "fast" => fast_tests(),
        "mock" => mock_heavy(None),
        "proof" => proof_heavy(None),
        "help" => help(),
        _ => help(),
    };
    code
}

fn help() -> ExitCode {
    eprintln!("xtask usage:\n  cargo run -p xtask -- fast           # fast suite (no proofs)\n  cargo run -p xtask -- mock           # heavy MockProver suite\n  cargo run -p xtask -- proof          # end-to-end proof suite (slow)\n");
    ExitCode::SUCCESS
}

fn run(mut cmd: Command) -> ExitCode {
    match cmd.status() {
        Ok(status) if status.success() => ExitCode::SUCCESS,
        Ok(status) => ExitCode::from(status.code().unwrap_or(1) as u8),
        Err(_) => ExitCode::from(1),
    }
}

fn fast_tests() -> ExitCode {
    let mut cmd = Command::new("cargo");
    cmd.args([
        "test",
        "-p",
        "nazgul-zkp",
        "--all-features",
        "--",
        "--ignored",
    ])
    .env_remove("NAZGUL_ZKP_RUN_PROOF");
    run(cmd)
}

fn mock_heavy(filter: Option<&str>) -> ExitCode {
    let mut cmd = Command::new("cargo");
    cmd.args([
        "test",
        "-p",
        "nazgul-zkp",
        "--features",
        "halo2",
        "--",
        "--ignored",
    ])
    .env("NAZGUL_ZKP_RUN_PROOF_MOCK", "1")
    .env("NAZGUL_ZKP_K", "12");
    if let Some(f) = filter {
        cmd.arg(f);
    }
    run(cmd)
}

fn proof_heavy(filter: Option<&str>) -> ExitCode {
    let mut cmd = Command::new("cargo");
    cmd.args([
        "test",
        "-p",
        "nazgul-zkp",
        "--features",
        "halo2",
        "--",
        "--ignored",
    ])
    .env("NAZGUL_ZKP_RUN_PROOF", "1")
    .env("NAZGUL_ZKP_K", "12")
    .env("NAZGUL_ZKP_MERKLE_LAYERS", "0")
        .env("NAZGUL_ZKP_RUN_PROOF_E2E", "1");
    if let Some(f) = filter {
        cmd.arg(f);
    }
    run(cmd)
}

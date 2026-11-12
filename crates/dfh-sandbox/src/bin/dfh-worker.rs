//! The sandbox worker on its own, for the tests of this crate; the harness binary has the same entry point.

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1) {
        Some(first) if first == dfh_sandbox::WORKER_ARG => dfh_sandbox::worker_main(&args[2..]),
        _ => {
            eprintln!(
                "dfh-worker is started only by dfir-harness, with `{}` as its first argument.",
                dfh_sandbox::WORKER_ARG
            );
            ExitCode::from(2)
        }
    }
}

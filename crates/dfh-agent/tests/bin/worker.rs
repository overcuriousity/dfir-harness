//! The sandbox worker for this crate's tests; the harness binary has the same entry point.

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().collect();
    dfh_sandbox::worker_main(args.get(2..).unwrap_or_default())
}

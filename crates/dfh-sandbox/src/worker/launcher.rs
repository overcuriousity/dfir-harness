use std::process::ExitCode;

use super::{Proof, exit_code, next_stage};
use crate::error::{Result, io};

/// Stays in the host's namespaces and starts the namespace stage.
pub(super) fn run(proof: Proof) -> Result<ExitCode> {
    let status = next_stage(&["ns", proof.name()]).status().map_err(io("start the namespace stage"))?;
    Ok(exit_code(status))
}

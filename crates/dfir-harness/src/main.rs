// Items are exercised by unit tests only until the subcommands use them.
#[cfg_attr(not(test), allow(dead_code))]
mod config;
#[cfg_attr(not(test), allow(dead_code))]
mod error;
#[cfg_attr(not(test), allow(dead_code))]
mod paths;

fn main() {}

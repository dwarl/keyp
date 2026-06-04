//! The `keyp` command-line entry point.
//!
//! Subcommands (`send`, `recv`, `keygen`, `trust`, `doctor`) are added in stage S1 and later.
//! Skeleton for the S0 scaffold.

fn main() {
    println!("keyp {} (skeleton)", env!("CARGO_PKG_VERSION"));
}

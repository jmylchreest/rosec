//! `rosec provider detach <id>`
//!
//! Removes the vault from the config file but leaves the vault file on disk.

use anyhow::Result;

use crate::config_path;

pub async fn run(id: &str) -> Result<()> {
    let cfg = config_path();
    if rosec_wasm::enrollment::detach(&cfg, id)?.is_none() {
        println!("No matching provider '{id}' to detach.");
        return Ok(());
    }
    println!("Detached vault '{id}' from {}", cfg.display());
    println!(
        "The vault file was NOT deleted. Use `rosec provider remove` to also delete the file."
    );
    println!("rosecd will hot-reload the config automatically if it is running.");
    Ok(())
}

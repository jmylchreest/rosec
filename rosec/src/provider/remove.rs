//! `rosec provider remove <id>`
//!
//! For external providers, removes the config entry.
//! For local vaults, also offers to delete the vault file from disk.

use anyhow::Result;

use crate::{config_path, prompt_field};

use super::expand_tilde;

pub async fn run(id: &str) -> Result<()> {
    let cfg = config_path();

    let Some(entry) = rosec_wasm::enrollment::detach(&cfg, id)? else {
        println!("No matching provider '{id}' to remove.");
        return Ok(());
    };
    let vault_path = entry
        .path
        .as_deref()
        .filter(|_| entry.kind == "local")
        .map(expand_tilde);
    println!("Removed provider '{id}' from {}", cfg.display());

    if let Some(ref path) = vault_path
        && std::path::Path::new(path).exists()
    {
        let confirm = prompt_field(
            &format!("Also delete the vault file at {path}? (yes/no)"),
            "no",
            "text",
        )
        .await?;
        if confirm.as_str() == "yes" {
            match std::fs::remove_file(path) {
                Ok(()) => println!("Deleted vault file: {path}"),
                Err(e) => eprintln!("warning: could not delete vault file {path}: {e}"),
            }
        } else {
            println!("Vault file kept at {path}.");
            println!("Use `rosec provider attach --path {path}` to re-attach later.");
        }
    }

    println!("rosecd will hot-reload the config automatically if it is running.");
    Ok(())
}

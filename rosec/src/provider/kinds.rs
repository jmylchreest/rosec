//! `rosec provider kinds` — list available provider kinds with their options.

use rosec_core::config_edit;

pub fn run() -> anyhow::Result<()> {
    println!("Available provider kinds:\n");
    println!("  local");
    println!("    A local encrypted vault file on disk.");
    println!("    Options: --id <id>, --path <path>, --collection <name>");
    println!();
    for kind in config_edit::KNOWN_KINDS {
        // "local" is already printed above with its custom description.
        if *kind == "local" {
            continue;
        }
        let required = config_edit::required_options_for_kind(kind);
        let optional = config_edit::optional_options_for_kind(kind);
        println!("  {kind}");
        if !required.is_empty() {
            println!("    Required:");
            crate::table::print(
                "      ",
                &[],
                required.iter().map(|&(key, desc)| [key, desc]),
            );
        }
        if !optional.is_empty() {
            println!("    Optional:");
            crate::table::print(
                "      ",
                &[],
                optional.iter().map(|&(key, desc)| [key, desc]),
            );
        }
        println!();
    }

    let cfg = crate::load_config()?;
    let registry = rosec_wasm::discovery::scan_plugins(
        cfg.service.wasm_prefer,
        cfg.service.wasm_verify,
        &cfg.service.wasm_trusted_key,
    );
    for kind in registry.kinds() {
        let plugin = registry
            .get(kind)
            .expect("kind from registry.kinds() must exist");
        if plugin.manifest.experimental {
            println!("  {kind}  [EXPERIMENTAL]");
        } else {
            println!("  {kind}");
        }
        println!("    {}", plugin.manifest.description);
        if !plugin.manifest.required_options.is_empty() {
            println!("    Required:");
            crate::table::print(
                "      ",
                &[],
                plugin
                    .manifest
                    .required_options
                    .iter()
                    .map(|opt| [&opt.key, &opt.description]),
            );
        }
        if !plugin.manifest.optional_options.is_empty() {
            println!("    Optional:");
            crate::table::print(
                "      ",
                &[],
                plugin
                    .manifest
                    .optional_options
                    .iter()
                    .map(|opt| [&opt.key, &opt.description]),
            );
        }
        println!();
    }
    Ok(())
}

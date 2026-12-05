use anyhow::{Context, Result, ensure};
use std::{fs, path::Path};

fn replace_block(source: &mut String, name: &str, content: &str) -> Result<()> {
    let start_marker = format!("# gendoc {name}\n");
    let start = source
        .find(&start_marker)
        .context("missing completion block")?
        + start_marker.len();
    let end = source[start..]
        .find(&format!("\n# end gendoc {name}"))
        .context("unterminated completion block")?;
    source.replace_range(start..start + end, content);
    Ok(())
}

fn zsh_array(name: &str, values: &[(&str, String)]) -> String {
    let mut out = format!("    local -a {name}=(");
    for (key, desc) in values {
        let desc = desc.replace(':', "\\:").replace('\'', "'\\''");
        out.push_str(&format!("\n        '{key}:{desc}'"));
    }
    out.push_str("\n    )");
    out
}

fn command_list(cli: &clap::Command) -> Vec<(&str, String)> {
    let mut commands = Vec::new();
    for command in cli.get_subcommands().filter(|c| !c.is_hide_set()) {
        let about = command
            .get_about()
            .map(ToString::to_string)
            .unwrap_or_default();
        for name in std::iter::once(command.get_name()).chain(command.get_visible_aliases()) {
            commands.push((name, about.clone()));
        }
    }
    commands
}

pub fn sync(root: &Path, check: bool) -> Result<()> {
    let mut cli = rosec_cli_spec::cli_compat::command();
    cli.build();
    let keys: Vec<_> = rosec_core::config_keys::CONFIG_KEYS
        .iter()
        .map(|(k, d)| (*k, d.to_string()))
        .collect();
    for (file, bash) in [
        ("contrib/bash/rosec.bash", true),
        ("contrib/zsh/_rosec", false),
    ] {
        let path = root.join(file);
        let original = fs::read_to_string(&path)?;
        let mut updated = original.clone();
        let key_block = if bash {
            let list = keys
                .iter()
                .map(|(k, _)| *k)
                .collect::<Vec<_>>()
                .join("\n    ");
            format!("__rosec_config_keys=(\n    {list}\n)")
        } else {
            zsh_array("keys", &keys)
        };
        replace_block(&mut updated, "keys", &key_block)?;
        for (marker, bash_var, zsh_var, command) in [
            ("commands", "commands", "commands", &cli),
            (
                "provider",
                "provider_subcmds",
                "subcmds",
                cli.find_subcommand("provider")
                    .context("missing provider command")?,
            ),
            (
                "config",
                "config_subcmds",
                "subcmds",
                cli.find_subcommand("config")
                    .context("missing config command")?,
            ),
        ] {
            let commands = command_list(command);
            let block = if bash {
                let names = commands
                    .iter()
                    .map(|(k, _)| *k)
                    .collect::<Vec<_>>()
                    .join(" ");
                format!("    local {bash_var}=\"{names}\"")
            } else {
                zsh_array(zsh_var, &commands)
            };
            replace_block(&mut updated, marker, &block)?;
        }
        if updated != original {
            ensure!(!check, "stale completion data in {file}");
            fs::write(path, updated)?;
        }
    }
    Ok(())
}

use anyhow::{Context, Result, ensure};
use clap::{CommandFactory, Parser};
use rosec_cli_spec::{cli::InstanceCli, cli_compat};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
};

mod completions;
mod providers;
mod schema;

type Pages = BTreeMap<String, String>;
const MARKER: &str = "generated_by: rosec-gendoc";

#[derive(Parser)]
#[command(about = "Generate Markdown reference pages from the current Rosec workspace")]
struct Args {
    /// Link between sibling pages by their rendered directory URLs (Colophon).
    #[arg(long)]
    pretty_links: bool,
    /// Include an additional directory containing a WASM policy and capability metadata. Repeat for multiple providers.
    #[arg(long)]
    provider_dir: Vec<PathBuf>,
    /// Refresh generated Bash and Zsh completion lists alongside the reference.
    #[arg(long)]
    completions: bool,
    /// Directory reserved for generated Markdown.
    #[arg(long)]
    out: PathBuf,
    /// Report missing, stale and obsolete pages without writing.
    #[arg(long)]
    check: bool,
}

fn page(title: &str) -> String {
    format!(
        "---\ntype: documentation\ntitle: {}\n{MARKER}\n---\n\n",
        serde_json::to_string(title).unwrap()
    )
}

fn prose(s: &str) -> String {
    // Colophon escapes code spans when rendering Markdown. Escape HTML only
    // outside them so examples and command placeholders remain copyable.
    s.split('`')
        .enumerate()
        .map(|(i, part)| {
            if i % 2 == 0 {
                part.replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;")
            } else {
                part.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("`")
        .replace('|', "\\|")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn commands(cmd: &clap::Command, name: &str, out: &mut String) {
    out.push_str(&format!("## `{name}`\n\n"));
    if let Some(about) = cmd.get_about() {
        out.push_str(&format!("{}\n\n", prose(&about.to_string())));
    }
    let aliases = cmd.get_visible_aliases().collect::<Vec<_>>();
    if !aliases.is_empty() {
        out.push_str(&format!("Aliases: `{}`\n\n", aliases.join("`, `")));
    }
    let mut command = cmd.clone();
    out.push_str(&format!("\n```text\n{}\n```\n\n", command.render_usage()));
    for arg in cmd
        .get_arguments()
        .filter(|arg| !arg.is_hide_set() && (!arg.is_global_set() || name == "rosec"))
    {
        let help = arg
            .get_help()
            .map(|v| prose(&v.to_string()))
            .unwrap_or_default();
        if let (Some(short), Some(_)) = (arg.get_short(), arg.get_long()) {
            out.push_str(&format!("- `-{short}`, `{arg}` {help}"));
        } else {
            out.push_str(&format!("- `{arg}` {help}"));
        }
        let defaults = arg
            .get_default_values()
            .iter()
            .map(|s| s.to_string_lossy())
            .collect::<Vec<_>>();
        if !defaults.is_empty() {
            out.push_str(&format!(" (default: `{}`)", defaults.join(", ")));
        }
        out.push('\n');
    }
    out.push('\n');
    for child in cmd
        .get_subcommands()
        .filter(|c| !c.is_hide_set() && c.get_name() != "help")
    {
        commands(child, &format!("{name} {}", child.get_name()), out);
    }
}

fn shipped_files(root: &Path, dir: &Path, files: &mut BTreeMap<String, String>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            shipped_files(root, &path, files)?;
        } else if entry.file_type()?.is_file()
            && matches!(
                path.extension().and_then(|v| v.to_str()),
                Some("service" | "socket" | "rules")
            )
        {
            let content = fs::read_to_string(&path)?;
            let purpose = content
                .lines()
                .find_map(|line| line.strip_prefix("Description="))
                .map(str::to_owned)
                .or_else(|| {
                    let name = content
                        .lines()
                        .find_map(|line| line.strip_prefix("Name="))?;
                    let exec = content
                        .lines()
                        .find_map(|line| line.strip_prefix("Exec="))?;
                    Some(format!("D-Bus activation for `{name}` with `{exec}`."))
                })
                .or_else(|| {
                    content
                        .lines()
                        .find_map(|line| line.strip_prefix("# "))
                        .map(str::to_owned)
                })
                .unwrap_or_default();
            files.insert(path.strip_prefix(root)?.display().to_string(), purpose);
        }
    }
    Ok(())
}

fn generate(root: &Path, pretty_links: bool, external: &[PathBuf]) -> Result<Pages> {
    let mut pages = Pages::new();
    let mut cli = page("Command reference");
    let mut app = cli_compat::command();
    app.build();
    commands(&app, "rosec", &mut cli);
    let mut instances = InstanceCli::command().bin_name("rosec provider <id>");
    instances.build();
    commands(&instances, "rosec provider <id>", &mut cli);
    pages.insert("commands.md".into(), cli);
    let mut files = BTreeMap::new();
    for path in ["contrib", "rosec/src/enable/templates"] {
        shipped_files(root, &root.join(path), &mut files)?;
    }
    let mut inventory = page("Shipped service and device files");
    inventory.push_str("| Source file | Purpose |\n| --- | --- |\n");
    for (path, description) in files {
        inventory.push_str(&format!("| `{path}` | {} |\n", prose(&description)));
    }
    pages.insert("shipped-files.md".into(), inventory);
    providers::generate(root, &mut pages, pretty_links, external)?;
    schema::generate(root, &mut pages)?;
    Ok(pages)
}

fn sync(out: &Path, pages: &Pages, check: bool) -> Result<()> {
    if !check {
        fs::create_dir_all(out)?;
    }
    let mut stale = Vec::new();
    let mut obsolete = Vec::new();
    if out.exists() {
        for entry in fs::read_dir(out)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.ends_with(".md") {
                continue;
            }
            ensure!(
                entry.file_type()?.is_file(),
                "expected a regular file at {}",
                entry.path().display()
            );
            let old = fs::read_to_string(entry.path())?;
            let owned = old.starts_with("---\n")
                && old
                    .lines()
                    .skip(1)
                    .take_while(|line| *line != "---")
                    .any(|line| line == MARKER);
            if pages.contains_key(&name) {
                ensure!(owned, "would overwrite authored page {name}");
            } else if owned {
                obsolete.push(name);
            }
        }
    }
    for (name, body) in pages {
        let path = out.join(name);
        if fs::read_to_string(&path).ok().as_ref() == Some(body) {
            continue;
        }
        stale.push(name.clone());
        if !check {
            let mut tmp = tempfile::NamedTempFile::new_in(out)?;
            tmp.write_all(body.as_bytes())?;
            tmp.persist(path)?;
        }
    }
    for name in obsolete {
        if !check {
            fs::remove_file(out.join(&name))?;
        }
        stale.push(name);
    }
    ensure!(
        !check || stale.is_empty(),
        "reference needs regeneration: {}",
        stale.join(", ")
    );
    Ok(())
}

fn main() -> Result<()> {
    let args = Args::parse();
    let cwd = std::env::current_dir()?;
    let root = cwd
        .ancestors()
        .find(|p| p.join("rosec-tools/gendoc/Cargo.toml").is_file())
        .context("run inside the Rosec checkout")?;
    let pages = generate(root, args.pretty_links, &args.provider_dir)?;
    if args.completions {
        completions::sync(root, args.check)?;
    }
    sync(&args.out, &pages, args.check)?;
    println!(
        "{} reference pages {}",
        pages.len(),
        if args.check { "verified" } else { "generated" }
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reference_documents_runtime_syntax() -> Result<()> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let pages = generate(&root, true, &[])?;
        completions::sync(&root, true)?;
        let guide = fs::read_to_string(root.join("doc/manual/configuration.md"))?;
        let (_, example) = guide
            .split_once("## Full example")
            .context("missing full example")?;
        let (_, toml) = example
            .split_once("```toml\n")
            .context("missing example fence")?;
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("config.toml");
        fs::write(&path, toml.split_once("```").context("unclosed example")?.0)?;
        let loaded = rosec_core::config_load::load(&path)?;
        assert!(loaded.config.provider.len() >= 2);
        assert!(loaded.config.autolock.on_logout);
        let commands = &pages["commands.md"];
        assert!(commands.contains("Deprecated; use: rosec provider &lt;id&gt; password add"));
        assert!(commands.contains("`-c`, `--config <CONFIG>`"));
        let config = &pages["config.md"];
        assert!(config.contains("`{name}`"));
        assert!(config.contains("## AutoLockPolicy"));
        assert!(config.contains("## ProviderClass"));
        assert!(
            config
                .contains("| `service.pam_allowed_providers` | `[\"native-vault\", \"enrolled\"]`")
        );
        assert!(config.contains("## WasmTrustedKey"));
        assert!(config.contains("| `bundled`"));
        assert!(config.contains("| `autolock.on_session_lock` | `false`"));
        assert!(
            pages["provider-gnome-keyring.md"].contains("Comma-separated list of keyring names")
        );
        let protocol = &pages["protocol.md"];
        let lock = protocol
            .split("## LockResponse\n")
            .nth(1)
            .unwrap()
            .split("## ")
            .next()
            .unwrap();
        assert!(lock.contains("| `ok`"));
        assert!(!lock.contains("| `result`"));
        assert!(protocol.contains("Set `kind` to the variant name"));
        assert!(protocol.contains("| `http`"));
        assert!(protocol.contains("| `auth_failed`"));
        assert!(pages["provider-gnome-keyring.md"].contains("`$home/.local/share/keyrings`"));
        Ok(())
    }

    #[test]
    fn generated_output_tracks_source_changes_and_protects_authored_pages() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        fs::create_dir_all(root.join("rosec-core/src"))?;
        fs::write(
            root.join("rosec-core/src/lib.rs"),
            "pub enum Capability { Sync }",
        )?;
        let plugin = root.join("rosec-new");
        fs::create_dir(&plugin)?;
        let policy = plugin.join("new.wasm.policy.toml");
        fs::write(&policy, "name='New provider'\nkind='new'")?;
        fs::write(plugin.join("capabilities.json"), r#"["sync"]"#)?;
        fs::create_dir_all(root.join("rosec-wasm/src"))?;
        for path in [
            "rosec-core/src/config.rs",
            "rosec-wasm/src/protocol.rs",
            "rosec-wasm/src/policy.rs",
        ] {
            fs::write(root.join(path), "")?;
        }
        fs::write(root.join("rosec-core/src/provider_options.rs"), "")?;
        fs::create_dir(root.join("contrib"))?;
        fs::create_dir_all(root.join("rosec/src/enable/templates"))?;
        fs::write(root.join("contrib/test.rules"), "# Device rule")?;
        fs::write(
            root.join("rosec/src/enable/templates/test.service"),
            "[Unit]\nDescription=Test service",
        )?;
        let pages = generate(root, false, &[])?;
        assert!(pages["shipped-files.md"].contains("contrib/test.rules"));
        assert!(pages["shipped-files.md"].contains("Test service"));
        let out = root.join("docs");
        sync(&out, &pages, false)?;
        sync(&out, &pages, true)?;
        fs::write(
            &policy,
            "name='New provider'\nkind='new'\n[options]\nrequired=['client_id']",
        )?;
        let external = tempfile::tempdir()?;
        fs::rename(&plugin, external.path().join("guest"))?;
        let mut pages = generate(root, false, &[external.path().join("guest")])?;
        assert!(pages["provider-new.md"].contains("client_id"));
        assert!(sync(&out, &pages, true).is_err());
        sync(&out, &pages, false)?;
        fs::write(out.join("handbook.md"), "# Authored")?;
        pages.remove("provider-new.md");
        sync(&out, &pages, false)?;
        assert!(!out.join("provider-new.md").exists());
        assert!(out.join("handbook.md").exists());
        pages.insert("handbook.md".into(), page("Conflict"));
        assert!(sync(&out, &pages, false).is_err());
        Ok(())
    }
}

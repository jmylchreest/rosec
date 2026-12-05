use anyhow::{Context, Result, ensure};
use clap::{CommandFactory, Parser};
use rosec_cli_spec::cli::{Cli, InstanceCli};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
};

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
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('{', "&#123;")
        .replace('}', "&#125;")
        .replace('|', "&#124;")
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
        out.push_str(&format!("- `{arg}` {help}"));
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
                .unwrap_or_default();
            files.insert(
                path.strip_prefix(root)?.display().to_string(),
                purpose.into(),
            );
        }
    }
    Ok(())
}

fn generate(root: &Path, pretty_links: bool) -> Result<Pages> {
    let mut pages = Pages::new();
    let mut cli = page("Command reference");
    let mut app = Cli::command();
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
    providers::generate(root, &mut pages, pretty_links)?;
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
    let pages = generate(root, args.pretty_links)?;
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
        let mut pages = Pages::new();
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
        providers::generate(root, &mut pages, false)?;
        let out = root.join("docs");
        sync(&out, &pages, false)?;
        sync(&out, &pages, true)?;
        fs::write(
            &policy,
            "name='New provider'\nkind='new'\n[options]\nrequired=['client_id']",
        )?;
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
        providers::generate(root, &mut pages, false)?;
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

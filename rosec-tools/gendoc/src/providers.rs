use super::{Pages, page, prose};
use anyhow::{Context, Result, ensure};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

fn normalize(name: &str) -> String {
    name.replace('_', "").to_ascii_lowercase()
}

fn capabilities(path: &Path, names: &BTreeMap<String, String>) -> Result<Vec<String>> {
    let list: Vec<String> = serde_json::from_slice(&fs::read(path)?)?;
    list.into_iter()
        .map(|raw| {
            names
                .get(&normalize(&raw))
                .cloned()
                .with_context(|| format!("unknown capability {raw} in {}", path.display()))
        })
        .collect()
}

fn codes(items: &[String]) -> String {
    items
        .iter()
        .map(|s| format!("`{s}`"))
        .collect::<Vec<_>>()
        .join(", ")
}

pub fn generate(
    root: &Path,
    pages: &mut Pages,
    pretty_links: bool,
    external: &[PathBuf],
) -> Result<()> {
    let ast = syn::parse_file(&fs::read_to_string(root.join("rosec-core/src/lib.rs"))?)?;
    let enumeration = ast
        .items
        .into_iter()
        .find_map(|item| match item {
            syn::Item::Enum(e) if e.ident == "Capability" => Some(e),
            _ => None,
        })
        .context("missing Capability enum")?;
    let mut names = BTreeMap::new();
    let mut glossary = String::new();
    for variant in enumeration.variants {
        let name = variant.ident.to_string();
        names.insert(normalize(&name), name.clone());
        let cli = rosec_cli_spec::CAPABILITY_CODES
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, c)| format!(" (CLI code `{c}`)"))
            .unwrap_or_default();
        glossary.push_str(&format!(
            "### {name}{cli}\n\n{}\n\n",
            super::schema::description(&variant.attrs)
        ));
    }
    let mut entries = BTreeMap::new();
    let local = rosec_vault::provider::LOCAL_CAPABILITIES
        .iter()
        .map(|v| format!("{v:?}"))
        .collect::<Vec<_>>();
    entries.insert(
        "local".to_owned(),
        ("Local vault".to_owned(), local, Vec::new(), String::new()),
    );
    let mut directories = external.to_vec();
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        if entry.file_type()?.is_dir()
            && (entry.file_name().to_string_lossy().starts_with("rosec-")
                || entry.path().join("capabilities.json").is_file())
        {
            directories.push(entry.path());
        }
    }
    for dir in directories {
        let mut policies = fs::read_dir(&dir)?.collect::<std::io::Result<Vec<_>>>()?;
        policies.retain(|f| {
            f.file_name()
                .to_string_lossy()
                .ends_with(".wasm.policy.toml")
        });
        if policies.is_empty()
            && !dir.join("capabilities.json").exists()
            && !external.contains(&dir)
        {
            continue;
        }
        ensure!(
            policies.len() == 1,
            "expected one provider policy in {}",
            dir.display()
        );
        for policy in policies {
            let data: toml::Table = fs::read_to_string(policy.path())?.parse()?;
            let kind = data
                .get("kind")
                .and_then(|v| v.as_str())
                .context("missing provider kind")?;
            ensure!(
                !kind.is_empty()
                    && kind
                        .bytes()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-'),
                "invalid kind {kind}"
            );
            let name = data
                .get("name")
                .and_then(|v| v.as_str())
                .context("missing provider name")?;
            let declared = capabilities(&dir.join("capabilities.json"), &names)?;
            let conditional = dir.join("scoped-cache-capabilities.json");
            let extra = if conditional.exists() {
                capabilities(&conditional, &names)?
            } else {
                vec![]
            };
            let mut options = String::new();
            if let Some(value) = data.get("options") {
                let policy: rosec_core::provider_options::OptionsPolicy =
                    value.clone().try_into()?;
                let mut descriptions = BTreeMap::new();
                let manifest_path = dir.join("manifest.json");
                if manifest_path.is_file() {
                    let manifest: serde_json::Value =
                        serde_json::from_slice(&fs::read(manifest_path)?)?;
                    ensure!(
                        manifest["kind"].as_str() == Some(kind),
                        "guest manifest kind differs from policy"
                    );
                    for group in ["required_options", "optional_options"] {
                        for option in manifest[group]
                            .as_array()
                            .context("expected manifest option descriptors")?
                        {
                            descriptions.insert(
                                option["key"]
                                    .as_str()
                                    .context("missing descriptor key")?
                                    .to_owned(),
                                prose(
                                    option["description"]
                                        .as_str()
                                        .context("missing descriptor description")?,
                                ),
                            );
                        }
                    }
                }
                if !policy.required.is_empty() || !policy.optional.is_empty() {
                    options.push_str("| Option | Required | Policy default | Meaning |\n| --- | --- | --- | --- |\n");
                }
                for (keys, required) in [(&policy.required, "Yes"), (&policy.optional, "No")] {
                    for key in keys {
                        let default = policy
                            .defaults
                            .get(key)
                            .map(|s| format!("`{}`", prose(s)))
                            .unwrap_or_else(|| "—".into());
                        let meaning = descriptions.get(key).map(String::as_str).unwrap_or("—");
                        options.push_str(&format!(
                            "| `{}` | {required} | {default} | {meaning} |\n",
                            prose(key)
                        ));
                    }
                }
                if options.is_empty() {
                    options.push_str("This policy declares no provider-specific options.\n");
                }
            }
            ensure!(
                entries
                    .insert(kind.to_owned(), (name.to_owned(), declared, extra, options))
                    .is_none(),
                "duplicate provider {kind}"
            );
        }
    }
    let mut index = page("Provider capabilities");
    index.push_str(
        "| Provider | Declared capabilities | With scoped cache | Setup |\n| --- | --- | --- | --- |\n",
    );
    for (kind, (name, mut caps, mut extra, options)) in entries {
        caps.sort();
        extra.sort();
        let caps = if caps.is_empty() {
            "None".into()
        } else {
            codes(&caps)
        };
        let extra = codes(&extra);
        let link = if pretty_links {
            format!("../provider-{kind}/")
        } else {
            format!("./provider-{kind}.md")
        };
        let mut detail = page(&name);
        let guide = if kind == "bitwarden-pm" {
            "bitwarden"
        } else {
            &kind
        };
        let setup = if pretty_links
            && root
                .join("doc/manual/providers")
                .join(format!("{guide}.md"))
                .is_file()
        {
            let setup = format!("[Set up {}](../providers/{guide}/)", prose(&name));
            detail.push_str(&format!("{setup}\n\n"));
            setup
        } else {
            String::new()
        };
        index.push_str(&format!(
            "| [{}]({link}) | {caps} | {extra} | {setup} |\n",
            prose(&name)
        ));
        detail.push_str(&format!(
            "Provider kind: `{kind}`\n\nDeclared capabilities: {caps}.\n\n"
        ));
        if !extra.is_empty() {
            detail.push_str(&format!("With scoped cache enabled: {extra}.\n\n"));
        }
        if !options.is_empty() {
            detail.push_str(&format!("## Plugin options\n\n{options}"));
        }
        pages.insert(format!("provider-{kind}.md"), detail);
    }
    index.push_str("\nThe host adds `LoginPassword` at runtime when a provider supports `OfflineCache`, offline caching is enabled, and its enrollment store is ready. Pending cache cleanup suppresses this capability.\n");
    index.push_str(&format!("\n## Capability reference\n\n{glossary}"));
    pages.insert("providers.md".into(), index);
    Ok(())
}

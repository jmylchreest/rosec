use super::{Pages, page, prose};
use anyhow::{Context, Result, ensure};
use std::{collections::BTreeMap, fs, path::Path};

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

pub fn generate(root: &Path, pages: &mut Pages, pretty_links: bool) -> Result<()> {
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
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir()
            || !entry.file_name().to_string_lossy().starts_with("rosec-")
        {
            continue;
        }
        let dir = entry.path();
        let mut policies = fs::read_dir(&dir)?.collect::<std::io::Result<Vec<_>>>()?;
        policies.retain(|f| {
            f.file_name()
                .to_string_lossy()
                .ends_with(".wasm.policy.toml")
        });
        ensure!(
            !dir.join("capabilities.json").exists() || policies.len() == 1,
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
            if let Some(table) = data.get("options").and_then(|v| v.as_table()) {
                if let Some(defaults) = table.get("defaults").and_then(|v| v.as_table()) {
                    for (key, value) in defaults {
                        let value = value.as_str().context("expected string option default")?;
                        options.push_str(&format!("- Default for `{key}` is `{value}`.\n"));
                    }
                }
                for (label, values) in table {
                    if let Some(values) = values.as_array() {
                        let values = values
                            .iter()
                            .map(|v| {
                                v.as_str()
                                    .map(str::to_owned)
                                    .context("expected option name")
                            })
                            .collect::<Result<Vec<_>>>()?;
                        if !values.is_empty() {
                            options.push_str(&format!("- {}: {}\n", prose(label), codes(&values)));
                        }
                    }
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
        "| Provider | Declared capabilities | With scoped cache |\n| --- | --- | --- |\n",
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
        index.push_str(&format!(
            "| [{}]({link}) | {caps} | {extra} |\n",
            prose(&name)
        ));
        let mut detail = page(&name);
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

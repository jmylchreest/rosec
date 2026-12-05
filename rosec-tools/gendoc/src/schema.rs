use super::{Pages, page, prose};
use anyhow::{Context, Result, bail};
use quote::ToTokens;
use std::{fs, path::Path};
use syn::{Attribute, Expr, Item, Lit, Meta, Token, punctuated::Punctuated};

pub fn description(attrs: &[Attribute]) -> String {
    let mut lines = Vec::new();
    for attr in attrs {
        if let Meta::NameValue(pair) = &attr.meta
            && pair.path.is_ident("doc")
            && let Expr::Lit(expr) = &pair.value
            && let Lit::Str(s) = &expr.lit
        {
            let line = s.value();
            if line.trim().is_empty() && !lines.is_empty() {
                break;
            }
            lines.push(line.trim().to_owned());
        }
    }
    // Rustdoc links refer to symbols inside rustdoc, outside the manual.
    let mut text = lines.join(" ");
    while let Some(end) = text.find("](") {
        let Some(start) = text[..end].rfind('[') else {
            break;
        };
        let Some(close) = text[end + 2..].find(')') else {
            break;
        };
        let label = text[start + 1..end].to_owned();
        text.replace_range(start..=end + 2 + close, &label);
    }
    prose(&text.replace("[`", "`").replace("`]", "`"))
}

fn variant_fields(fields: &syn::Fields) -> String {
    fields
        .iter()
        .map(|field| {
            let ty = field.ty.to_token_stream().to_string();
            match &field.ident {
                Some(name) => format!("{name}: {ty}"),
                None => ty,
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn serde_metadata(attrs: &[Attribute]) -> Result<Vec<Meta>> {
    let mut metadata = Vec::new();
    for attr in attrs.iter().filter(|attr| attr.path().is_ident("serde")) {
        metadata.extend(attr.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)?);
    }
    Ok(metadata)
}

fn string_values<'a>(metadata: &'a [Meta], key: &'a str) -> impl Iterator<Item = String> + 'a {
    metadata.iter().filter_map(move |meta| match meta {
        Meta::NameValue(pair) if pair.path.is_ident(key) => match &pair.value {
            Expr::Lit(expr) => match &expr.lit {
                Lit::Str(value) => Some(value.value()),
                _ => None,
            },
            _ => None,
        },
        _ => None,
    })
}

fn variant_name(name: &str, rule: Option<&str>) -> Result<String> {
    match rule {
        None => Ok(name.into()),
        Some("lowercase") => Ok(name.to_ascii_lowercase()),
        Some("snake_case" | "kebab-case") => {
            let separator = if rule == Some("snake_case") { '_' } else { '-' };
            let mut value = String::new();
            for (i, ch) in name.char_indices() {
                if i > 0 && ch.is_ascii_uppercase() {
                    value.push(separator);
                }
                value.push(ch.to_ascii_lowercase());
            }
            Ok(value)
        }
        Some(other) => bail!("unsupported serde variant rename rule {other}"),
    }
}

fn row(out: &mut String, name: &str, ty: &str, attrs: &[Attribute], metadata: &[Meta]) {
    let ty = if ty.is_empty() {
        String::new()
    } else {
        format!(
            "`{}`",
            ty.replace(" :: ", "::")
                .replace(" < ", "<")
                .replace(" >", ">")
                .replace(" ,", ",")
        )
    };
    let mut docs = description(attrs);
    for alias in string_values(metadata, "alias") {
        docs = format!("{} Also accepts `{alias}`.", docs.trim_end());
    }
    out.push_str(&format!("| `{name}` | {ty} | {} |\n", docs.trim()));
}

fn struct_fields(out: &mut String, fields: &syn::Fields, items: &[Item]) -> Result<()> {
    for field in fields {
        let metadata = serde_metadata(&field.attrs)?;
        let ty = field.ty.to_token_stream().to_string();
        if metadata.iter().any(|m| m.path().is_ident("flatten")) {
            let nested = items
                .iter()
                .find_map(|item| match item {
                    Item::Struct(s) if s.ident == ty => Some(&s.fields),
                    _ => None,
                })
                .with_context(|| format!("missing flattened type {ty}"))?;
            struct_fields(out, nested, items)?;
        } else {
            let name = string_values(&metadata, "rename")
                .next()
                .or_else(|| field.ident.as_ref().map(ToString::to_string))
                .unwrap_or_else(|| "(value)".into());
            row(out, &name, &ty, &field.attrs, &metadata);
        }
    }
    Ok(())
}

fn declarations(src: &str, selected: Option<&[&str]>) -> Result<String> {
    let mut out = String::new();
    let items = syn::parse_file(src)?.items;
    for item in &items {
        let (name, attrs) = match item {
            Item::Struct(s) if matches!(s.vis, syn::Visibility::Public(_)) => (&s.ident, &s.attrs),
            Item::Enum(e) if matches!(e.vis, syn::Visibility::Public(_)) => (&e.ident, &e.attrs),
            _ => continue,
        };
        if selected.is_some_and(|names| !names.iter().any(|s| name == s)) {
            continue;
        }
        let derives = attrs
            .iter()
            .filter(|a| a.path().is_ident("derive"))
            .map(|a| a.meta.to_token_stream().to_string())
            .collect::<String>();
        if !derives.contains("Serialize") && !derives.contains("Deserialize") {
            continue;
        }
        let metadata = serde_metadata(attrs)?;
        out.push_str(&format!("## {name}\n\n{}\n\n", description(attrs)));
        if let Some(tag) = string_values(&metadata, "tag").next() {
            out.push_str(&format!(
                "Set `{tag}` to the variant name and place its fields alongside it.\n\n"
            ));
        }
        out.push_str("| Serialized field or variant | Rust type or fields | Description |\n| --- | --- | --- |\n");
        match item {
            Item::Struct(s) => struct_fields(&mut out, &s.fields, &items)?,
            Item::Enum(e) => {
                let rename = string_values(&metadata, "rename_all").next();
                for variant in &e.variants {
                    let attrs = serde_metadata(&variant.attrs)?;
                    let name = match string_values(&attrs, "rename").next() {
                        Some(name) => name,
                        None => variant_name(&variant.ident.to_string(), rename.as_deref())?,
                    };
                    row(
                        &mut out,
                        &name,
                        &variant_fields(&variant.fields),
                        &variant.attrs,
                        &attrs,
                    );
                }
            }
            _ => unreachable!(),
        }
        out.push('\n');
    }
    Ok(out)
}

pub fn generate(root: &Path, pages: &mut Pages) -> Result<()> {
    for (slug, title, path) in [
        (
            "config",
            "Configuration declarations",
            "rosec-core/src/config.rs",
        ),
        (
            "protocol",
            "Plugin protocol declarations",
            "rosec-wasm/src/protocol.rs",
        ),
        (
            "policy",
            "Plugin policy declarations",
            "rosec-wasm/src/policy.rs",
        ),
    ] {
        let mut body = page(title);
        body.push_str(&declarations(
            &fs::read_to_string(root.join(path)).with_context(|| path)?,
            None,
        )?);
        if slug == "policy" {
            body.push_str(&declarations(
                &fs::read_to_string(root.join("rosec-core/src/provider_options.rs"))?,
                None,
            )?);
        }
        if slug == "config" {
            let sample: rosec_core::config::Config = toml::from_str("")?;
            let shared = fs::read_to_string(root.join("rosec-core/src/lib.rs"))?;
            body.push_str("## Settings available through the CLI\n\nUse `rosec config get KEY` to inspect a setting and `rosec config set KEY VALUE` to edit it.\n\n| Key | Default (CLI) | Meaning |\n| --- | --- | --- |\n");
            for (key, meaning) in rosec_core::config_keys::CONFIG_KEYS {
                let default = rosec_core::config_keys::config_get_value(&sample, key)?;
                body.push_str(&format!("| `{key}` | `{default}` | {} |\n", prose(meaning)));
            }
            body.push('\n');
            body.push_str(&declarations(
                &shared,
                Some(&[
                    "AutoLockOverride",
                    "AutoLockPolicy",
                    "DedupStrategy",
                    "DedupTimeFallback",
                    "WasmPreference",
                    "WasmTrustedKey",
                    "WasmVerify",
                ]),
            )?);
            body.push_str("## Configuration includes\n\nUse the top-level `include = [\"file.toml\"]` directive to load configuration fragments before the current file. Relative paths start at the directory of the including file.\n\n");
            body.push_str(&format!("## Empty configuration\n\nRosec serializes an empty configuration as follows.\n\n```toml\n{}\n```\n",toml::to_string_pretty(&sample)?));
        }
        pages.insert(format!("{slug}.md"), body);
    }
    Ok(())
}

use super::{Pages, page, prose};
use anyhow::{Context, Result};
use quote::ToTokens;
use std::{fs, path::Path};
use syn::{Attribute, Expr, Lit, Meta};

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

fn declarations(src: &str) -> Result<String> {
    let mut out = String::new();
    for item in syn::parse_file(src)?.items {
        let (name, attrs, members) = match item {
            syn::Item::Struct(s) if matches!(s.vis, syn::Visibility::Public(_)) => {
                let members = s
                    .fields
                    .iter()
                    .map(|f| {
                        (
                            f.ident
                                .as_ref()
                                .map(ToString::to_string)
                                .unwrap_or_else(|| "0".into()),
                            f.ty.to_token_stream().to_string(),
                            description(&f.attrs),
                        )
                    })
                    .collect::<Vec<_>>();
                (s.ident, s.attrs, members)
            }
            syn::Item::Enum(e) if matches!(e.vis, syn::Visibility::Public(_)) => {
                let members = e
                    .variants
                    .iter()
                    .map(|v| {
                        (
                            v.ident.to_string(),
                            variant_fields(&v.fields),
                            description(&v.attrs),
                        )
                    })
                    .collect();
                (e.ident, e.attrs, members)
            }
            _ => continue,
        };
        let derives = attrs
            .iter()
            .filter(|a| a.path().is_ident("derive"))
            .map(|a| a.meta.to_token_stream().to_string())
            .collect::<String>();
        if !derives.contains("Serialize") && !derives.contains("Deserialize") {
            continue;
        }
        out.push_str(&format!(
            "## {name}\n\n{}\n\n| Rust member | Declaration | Description |\n| --- | --- | --- |\n",
            description(&attrs)
        ));
        for (member, ty, docs) in members {
            let ty = if ty.is_empty() {
                String::new()
            } else {
                format!(
                    "`{}`",
                    ty.replace(" :: ", "::")
                        .replace(" < ", "<")
                        .replace(" >", ">")
                )
            };
            out.push_str(&format!("| `{member}` | {ty} | {docs} |\n"));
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
        )?);
        if slug == "config" {
            let sample: rosec_core::config::Config = toml::from_str("")?;
            body.push_str(&format!("## Empty configuration\n\nRosec serializes an empty configuration as follows.\n\n```toml\n{}\n```\n",toml::to_string_pretty(&sample)?));
        }
        pages.insert(format!("{slug}.md"), body);
    }
    Ok(())
}

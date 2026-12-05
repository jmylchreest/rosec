use crate::manifest::{Entry, render};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::BufRead,
    path::{Path, PathBuf},
};

#[derive(Deserialize)]
struct Message {
    reason: String,
    manifest_path: Option<PathBuf>,
    #[serde(default)]
    filenames: Vec<PathBuf>,
    target: Option<Target>,
}

#[derive(Deserialize)]
struct Target {
    crate_types: Vec<String>,
}

pub fn stage(
    output: &Path,
    install_dir: &Path,
    providers: &[PathBuf],
    input: impl BufRead,
) -> Result<PathBuf> {
    let mut modules = BTreeMap::new();
    for provider in providers {
        let manifest = provider
            .join("Cargo.toml")
            .canonicalize()
            .with_context(|| format!("locating guest manifest in {}", provider.display()))?;
        ensure!(
            modules.insert(manifest, None).is_none(),
            "duplicate guest {}",
            provider.display()
        );
    }
    for line in input.lines() {
        let message: Message =
            serde_json::from_str(&line?).context("reading Cargo build message")?;
        if message.reason != "compiler-artifact"
            || !message
                .target
                .is_some_and(|t| t.crate_types.iter().any(|kind| kind == "cdylib"))
        {
            continue;
        }
        let Some(slot) = message
            .manifest_path
            .as_ref()
            .and_then(|m| modules.get_mut(m))
        else {
            continue;
        };
        for path in message
            .filenames
            .into_iter()
            .filter(|p| p.extension().is_some_and(|ext| ext == "wasm"))
        {
            ensure!(
                slot.as_ref().is_none_or(|existing| existing == &path),
                "ambiguous WASM artifacts for {}",
                path.display()
            );
            *slot = Some(path);
        }
    }

    // Claim a fresh output directory. A failed attempt can only remove its own files.
    fs::create_dir(output).with_context(|| format!("creating {}", output.display()))?;
    let result = (|| {
        let staged = output.join("providers");
        fs::create_dir(&staged)?;
        let mut bundles = Vec::new();
        for (manifest, module) in modules {
            let module =
                module.with_context(|| format!("Cargo omitted WASM for {}", manifest.display()))?;
            let name = module
                .file_name()
                .and_then(|s| s.to_str())
                .context("invalid WASM filename")?;
            let wasm = staged.join(name);
            ensure!(!wasm.exists(), "duplicate module filename: {name}");
            let policy_name = format!("{name}.policy.toml");
            let policy = staged.join(&policy_name);
            let source_policy = manifest.with_file_name(policy_name);
            fs::copy(&module, &wasm).with_context(|| format!("copying {}", module.display()))?;
            fs::copy(&source_policy, &policy)
                .with_context(|| format!("copying {}", source_policy.display()))?;
            bundles.push(Entry::from_files(&install_dir.join(name), &wasm, &policy)?);
        }
        let initial = format!("{}\n", render(&mut bundles)?);
        let digest = data_encoding::HEXLOWER.encode(&Sha256::digest(initial.as_bytes()));
        let generation = install_dir.join(&digest);
        for entry in &mut bundles {
            entry.path =
                generation.join(entry.path.file_name().context("missing module filename")?);
        }
        fs::write(
            output.join("manifest.json"),
            format!("{}\n", render(&mut bundles)?),
        )?;
        Ok(generation)
    })();
    if result.is_err() {
        fs::remove_dir_all(output)?;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_staging_leaves_output_available_for_retry() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let guest = tmp.path().join("guest");
        fs::create_dir(&guest)?;
        let manifest = guest.join("Cargo.toml");
        fs::write(&manifest, "")?;
        let wasm = tmp.path().join("different_name.wasm");
        fs::write(&wasm, b"built module")?;
        let message = serde_json::json!({
            "reason": "compiler-artifact",
            "manifest_path": manifest.canonicalize()?,
            "target": {"crate_types": ["cdylib"]},
            "filenames": [wasm]
        })
        .to_string();
        let output = tmp.path().join("stage");
        let run = |input: &str| {
            stage(
                &output,
                Path::new("/opt/providers"),
                std::slice::from_ref(&guest),
                input.as_bytes(),
            )
        };
        assert!(run("").is_err());
        assert!(run(&message).is_err());
        assert!(!output.exists());
        fs::write(guest.join("different_name.wasm.policy.toml"), b"policy")?;
        run(&message)?;
        assert!(run(&message).is_err());
        assert_eq!(
            fs::read(output.join("providers/different_name.wasm"))?,
            b"built module"
        );
        Ok(())
    }
}

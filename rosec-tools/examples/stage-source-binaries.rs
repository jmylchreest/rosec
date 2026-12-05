//! Internal source-install helper. Reads Cargo artifact messages on stdin.
use anyhow::{Context, Result, ensure};
use clap::Parser;
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, BufRead},
    path::{Path, PathBuf},
};

#[derive(Parser)]
struct Args {
    destination: PathBuf,
    names: Vec<String>,
}

#[derive(Deserialize)]
struct CargoMessage {
    reason: String,
    executable: Option<PathBuf>,
    target: Option<Target>,
}

#[derive(Deserialize)]
struct Target {
    name: String,
    kind: Vec<String>,
}

fn binaries(destination: &Path, names: &[String], input: impl BufRead) -> Result<()> {
    let mut missing: BTreeSet<&str> = names.iter().map(String::as_str).collect();
    for name in &missing {
        ensure!(
            Path::new(name).file_name().and_then(|s| s.to_str()) == Some(name),
            "invalid binary name: {name}"
        );
    }
    let mut paths = BTreeMap::new();
    for line in input.lines() {
        let message: CargoMessage = serde_json::from_str(&line?)?;
        if message.reason != "compiler-artifact" {
            continue;
        }
        let Some(path) = message.executable else {
            continue;
        };
        let target = message.target.context("missing Cargo artifact target")?;
        if !names.contains(&target.name) || !target.kind.iter().any(|k| k == "bin") {
            continue;
        }
        missing.remove(target.name.as_str());
        match paths.entry(target.name) {
            std::collections::btree_map::Entry::Occupied(entry) => {
                ensure!(
                    entry.get() == &path,
                    "Cargo reported multiple executables for {}",
                    entry.key()
                );
            }
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(path);
            }
        }
    }
    ensure!(
        missing.is_empty(),
        "Cargo omitted required executables: {}",
        missing.into_iter().collect::<Vec<_>>().join(", ")
    );
    fs::create_dir(destination).with_context(|| format!("creating {}", destination.display()))?;
    for (name, path) in paths {
        let result = (|| -> io::Result<()> {
            io::copy(
                &mut File::open(&path)?,
                &mut File::create_new(destination.join(name))?,
            )?;
            Ok(())
        })();
        if let Err(error) = result {
            fs::remove_dir_all(destination)?;
            return Err(error).with_context(|| format!("staging {}", path.display()));
        }
    }
    Ok(())
}

fn main() -> Result<()> {
    let args = Args::parse();
    binaries(&args.destination, &args.names, io::stdin().lock())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn staging_validates_artifacts_before_publishing() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let dest = directory.path().join("bin");
        let source = directory.path().join("built");
        fs::write(&source, b"test executable")?;
        let artifact = |path: &Path| {
            json!({"reason":"compiler-artifact","target":{"name":"demo","kind":["bin"]},"executable":path}).to_string()
        };
        let good = artifact(&source);
        let missing = artifact(&directory.path().join("missing"));
        let names = ["demo".to_owned()];
        for invalid in [String::new(), format!("{good}\n{missing}"), missing] {
            assert!(binaries(&dest, &names, invalid.as_bytes()).is_err());
            assert!(!dest.exists());
        }
        binaries(&dest, &names, format!("{good}\n{good}").as_bytes())?;
        assert_eq!(fs::read(dest.join("demo"))?, b"test executable");
        assert!(binaries(&dest, &names, good.as_bytes()).is_err());
        Ok(())
    }
}

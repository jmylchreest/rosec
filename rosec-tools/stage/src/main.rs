use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, BufRead, Read},
    path::{Component, Path, PathBuf},
};

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Hash final WASM and policy files and print the build-time trust manifest.
    Manifest {
        #[arg(long, required = true, num_args = 3, value_names = ["WASM", "POLICY", "INSTALLED_PATH"])]
        bundle: Vec<String>,
    },
    /// Read Cargo JSON messages from stdin and copy the requested binaries.
    Binaries {
        destination: PathBuf,
        names: Vec<String>,
    },
}

#[derive(Serialize)]
struct Entry<'a> {
    path: &'a str,
    wasm_sha256: String,
    policy_sha256: String,
}

fn hash(path: &str) -> Result<String> {
    let mut file = File::open(path).with_context(|| format!("opening {path}"))?;
    let mut digest = Sha256::new();
    let mut buffer = [0; 65536];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        digest.update(&buffer[..n]);
    }
    Ok(data_encoding::HEXLOWER.encode(&digest.finalize()))
}

fn manifest(bundles: &[String]) -> Result<String> {
    let mut entries = BTreeMap::new();
    let (triples, remainder) = bundles.as_chunks::<3>();
    ensure!(remainder.is_empty(), "incomplete provider bundle");
    for [wasm, policy, installed] in triples {
        let path = Path::new(installed);
        ensure!(
            path.is_absolute() && !path.components().any(|c| c == Component::ParentDir),
            "install path must be absolute without '..': {installed}"
        );
        ensure!(
            !entries.contains_key(installed),
            "duplicate install path: {installed}"
        );
        entries.insert(
            installed,
            Entry {
                path: installed,
                wasm_sha256: hash(wasm)?,
                policy_sha256: hash(policy)?,
            },
        );
    }
    let json = serde_json::to_string_pretty(&entries.into_values().collect::<Vec<_>>())?;
    // The source-install directory name hashes these exact bytes, including
    // the original manifest writer's ASCII escaping of non-ASCII paths.
    use std::fmt::Write;
    let mut ascii = String::new();
    for c in json.chars() {
        if c < '\u{7f}' {
            ascii.push(c);
        } else {
            for unit in c.encode_utf16(&mut [0; 2]) {
                write!(ascii, "\\u{unit:04x}")?;
            }
        }
    }
    Ok(ascii)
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
    match Cli::parse().action {
        Action::Manifest { bundle } => println!("{}", manifest(&bundle)?),
        Action::Binaries { destination, names } => {
            binaries(&destination, &names, io::stdin().lock())?
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonical_manifest_preserves_install_generation() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let file = directory.path().join("provider");
        fs::write(&file, b"abc")?;
        let input = file.to_str().unwrap();
        let bundles = [input, input, "/z", input, input, "/a🌹"].map(str::to_owned);
        let digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let entry = |path| {
            format!(
                "  {{\n    \"path\": \"{path}\",\n    \"wasm_sha256\": \"{digest}\",\n    \"policy_sha256\": \"{digest}\"\n  }}"
            )
        };
        assert_eq!(
            manifest(&bundles)?,
            format!("[\n{},\n{}\n]", entry("/a\\ud83c\\udf39"), entry("/z"))
        );
        for path in ["/z", "relative", "/a/../b"] {
            let mut invalid = bundles.clone();
            invalid[5] = path.into();
            assert!(manifest(&invalid).is_err());
        }
        Ok(())
    }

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

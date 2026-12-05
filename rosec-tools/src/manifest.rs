use anyhow::{Context, Result, ensure};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::File,
    io::Read,
    path::{Component, Path},
};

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

pub fn manifest(bundles: &[String]) -> Result<String> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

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
}

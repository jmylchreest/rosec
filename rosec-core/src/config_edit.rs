//! Structure-preserving edits to `config.toml`.
//!
//! Uses `toml_edit` so that existing comments, formatting, and unrelated
//! sections are left untouched when adding or removing provider entries.

mod detach;

use std::path::Path;

use anyhow::{Context, Result, bail};
use toml_edit::{DocumentMut, Item, Table, value};

/// Move or clear an alias in the effective collection configuration.
pub fn assign_collection_alias(
    collections: &mut [crate::config::CollectionConfig],
    all_aliases: &mut Vec<String>,
    name: &str,
    target: Option<&str>,
) -> Result<bool> {
    use crate::config::{ALL_COLLECTION_ID, valid_collection_component};
    anyhow::ensure!(
        name != ALL_COLLECTION_ID && valid_collection_component(name),
        "invalid or reserved collection alias '{name}'"
    );
    if let Some(id) = target {
        anyhow::ensure!(
            id == ALL_COLLECTION_ID || collections.iter().any(|entry| entry.id == id),
            "unknown collection '{id}'"
        );
    }
    let mut removed = all_aliases.iter().any(|alias| alias == name);
    all_aliases.retain(|alias| alias != name);
    if target == Some(ALL_COLLECTION_ID) {
        all_aliases.push(name.into());
    }
    for entry in collections {
        removed |= entry.aliases.iter().any(|alias| alias == name);
        entry.aliases.retain(|alias| alias != name);
        if target == Some(entry.id.as_str()) {
            entry.aliases.push(name.into());
        }
    }
    Ok(removed)
}

pub use lock_config as lock_collection_config;

/// Serialize config edits across CLI and daemon processes.
pub fn lock_config(config_path: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;

    let path = config_edit_path(config_path)?;
    let parent = path.parent().context("config path has no parent")?;
    std::fs::create_dir_all(parent)?;
    let lock = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path.with_extension("collection.lock"))?;
    lock.lock()?;
    detach::recover(&path)?;
    Ok(lock)
}

fn config_edit_path(config_path: &Path) -> Result<std::path::PathBuf> {
    let mut path = std::path::absolute(config_path)?;
    // A symlink target can be temporarily absent during conflict repair.
    for _ in 0..40 {
        match path.canonicalize() {
            Ok(target) => return Ok(target),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                match std::fs::read_link(&path) {
                    Ok(link) => {
                        path = path
                            .parent()
                            .context("missing config directory")?
                            .join(link)
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(path),
                    Err(error) => return Err(error.into()),
                }
            }
            Err(error) => return Err(error.into()),
        }
    }
    bail!("too many config symlinks")
}

pub fn recover_detach(config_path: &Path) -> Result<()> {
    if detach::needs_recovery(&config_edit_path(config_path)?)? {
        drop(lock_config(config_path)?);
    }
    Ok(())
}

/// Write the effective collection list as a root-level override of included lists.
pub fn set_collections(
    config_path: &Path,
    collections: &[crate::config::CollectionConfig],
    all_aliases: &[String],
) -> Result<()> {
    write_collections(config_path, collections, all_aliases, None)
}

pub fn write_collections(
    config_path: &Path,
    collections: &[crate::config::CollectionConfig],
    all_aliases: &[String],
    all_label: Option<&str>,
) -> Result<()> {
    use std::io::Write;

    fn strings(values: &[String]) -> toml_edit::Array {
        values.iter().map(String::as_str).collect()
    }

    let raw = read_or_empty(config_path)?;
    let mut doc = parse_document(config_path, &raw)?;
    let mut tables = toml_edit::ArrayOfTables::new();
    for collection in collections {
        let mut table = Table::new();
        table["id"] = value(&collection.id);
        if let Some(label) = &collection.label {
            table["label"] = value(label);
        }
        table["providers"] = value(strings(&collection.providers));
        if let Some(writer) = &collection.write_provider {
            table["write_provider"] = value(writer);
        }
        if !collection.aliases.is_empty() {
            table["aliases"] = value(strings(&collection.aliases));
        }
        tables.push(table);
    }
    doc["collection"] = if collections.is_empty() {
        value(toml_edit::Array::new())
    } else {
        Item::ArrayOfTables(tables)
    };

    doc["all_collection_aliases"] = value(strings(all_aliases));
    if let Some(label) = all_label {
        doc["all_collection_label"] = value(label);
    }

    let path = config_edit_path(config_path)?;
    let parent = path.parent().context("config path has no parent")?;
    std::fs::create_dir_all(parent)?;
    let updated = doc.to_string();
    anyhow::ensure!(
        updated.len() as u64 <= crate::config_load::MAX_FILE_BYTES,
        "updated configuration exceeds 1 MiB"
    );
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.write_all(updated.as_bytes())?;
    temp.as_file().sync_all()?;
    temp.persist(&path)
        .with_context(|| format!("failed to update {}", path.display()))?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn access_acl(source: &std::fs::File) -> Result<Option<Vec<u8>>> {
    use rustix::fs::{fgetxattr, fgetxattr_query};
    use rustix::io::Errno;
    let name = "system.posix_acl_access";
    match fgetxattr_query(source, name) {
        Ok(size) => {
            let mut acl = vec![0; size];
            let len = fgetxattr(source, name, acl.as_mut_slice())?;
            acl.truncate(len);
            Ok(Some(acl))
        }
        Err(Errno::NODATA | Errno::NOTSUP) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

#[cfg(target_os = "linux")]
fn copy_access_acl(source: &std::fs::File, destination: &std::fs::File) -> Result<()> {
    use rustix::fs::{XattrFlags, fremovexattr, fsetxattr};
    use rustix::io::Errno;
    let name = "system.posix_acl_access";
    match access_acl(source)? {
        Some(acl) => fsetxattr(destination, name, &acl, XattrFlags::empty())?,
        None => match fremovexattr(destination, name) {
            Ok(()) | Err(Errno::NODATA | Errno::NOTSUP) => (),
            Err(error) => return Err(error.into()),
        },
    }
    Ok(())
}

fn prepare_doc(
    config_path: &Path,
    data: &str,
    source: Option<std::fs::File>,
) -> Result<(std::path::PathBuf, tempfile::NamedTempFile)> {
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, fchown};
    let path = config_edit_path(config_path)?;
    let parent = path.parent().context("config path has no parent")?;
    std::fs::create_dir_all(parent)?;
    anyhow::ensure!(
        data.len() as u64 <= crate::config_load::MAX_FILE_BYTES,
        "updated configuration exceeds 1 MiB"
    );
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(data.as_bytes())?;
    match source.map_or_else(|| std::fs::OpenOptions::new().write(true).open(&path), Ok) {
        Ok(existing) => {
            let metadata = existing.metadata()?;
            anyhow::ensure!(metadata.is_file(), "config must be a regular file");
            let new = tmp.as_file().metadata()?;
            if (metadata.uid(), metadata.gid()) != (new.uid(), new.gid()) {
                fchown(tmp.as_file(), Some(metadata.uid()), Some(metadata.gid()))?;
            }
            #[cfg(target_os = "linux")]
            copy_access_acl(&existing, tmp.as_file())?;
            tmp.as_file().set_permissions(metadata.permissions())?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            anyhow::ensure!(
                std::fs::symlink_metadata(&path).is_err(),
                "config symlink target missing"
            );
        }
        Err(e) => return Err(e.into()),
    }
    tmp.as_file().sync_all()?;
    Ok((path, tmp))
}

fn write_doc(config_path: &Path, raw: &str, doc: &DocumentMut) -> Result<()> {
    let (path, tmp) = prepare_doc(config_path, &doc.to_string(), None)?;
    let parent = path.parent().context("missing config directory")?;
    anyhow::ensure!(
        config_edit_path(config_path)? == path && read_or_empty(&path)? == raw,
        "configuration changed during edit; retry"
    );
    tmp.persist(path.as_path())?;
    std::fs::File::open(parent)?.sync_all()?;
    Ok(())
}

/// Add a new `[[provider]]` entry to the config file.
///
/// `id` must be unique within the file; returns an error if it is already
/// present.  `kind` is the provider type string (e.g. `"bitwarden-pm"`,
/// `"bitwarden-sm"`, `"local"`).
///
/// For `kind = "local"`, `path` should be provided as an option with key
/// `"path"`.  The `"path"` and `"collection"` keys are written as top-level
/// fields on the provider entry; all other options go under `[provider.options]`.
pub fn add_provider(
    config_path: &Path,
    id: &str,
    kind: &str,
    options: &[(String, String)],
) -> Result<()> {
    let _lock = lock_config(config_path)?;
    let raw = read_or_empty(config_path)?;
    let mut doc = parse_document(config_path, &raw)?;

    if provider_ids(&doc).any(|existing| existing == id) {
        bail!(
            "provider '{id}' already exists in {}",
            config_path.display()
        );
    }

    // Top-level fields that go directly on the provider entry, not in [options].
    const TOP_LEVEL_KEYS: &[&str] = &["collection", "path"];

    let collection: Option<&str> = options
        .iter()
        .find(|(k, _)| k == "collection")
        .map(|(_, v)| v.as_str());
    let path: Option<&str> = options
        .iter()
        .find(|(k, _)| k == "path")
        .map(|(_, v)| v.as_str());
    let provider_options: Vec<_> = options
        .iter()
        .filter(|(k, _)| !TOP_LEVEL_KEYS.contains(&k.as_str()))
        .collect();

    let mut entry = Table::new();
    entry.set_implicit(false);
    entry["id"] = value(id);
    entry["kind"] = value(kind);

    if let Some(p) = path {
        entry["path"] = value(p);
    }

    if let Some(col) = collection {
        entry["collection"] = value(col);
    }

    if !provider_options.is_empty() {
        let mut opts = Table::new();
        for (k, v) in &provider_options {
            opts[k.as_str()] = value(v.as_str());
        }
        entry["options"] = Item::Table(opts);
    }

    if doc
        .get("provider")
        .and_then(Item::as_array)
        .is_some_and(|array| array.is_empty())
    {
        doc.remove("provider");
    }
    let providers = doc
        .entry("provider")
        .or_insert_with(|| Item::ArrayOfTables(toml_edit::ArrayOfTables::new()))
        .as_array_of_tables_mut()
        .context("`provider` key is not an array-of-tables")?;

    providers.push(entry);

    write_doc(config_path, &raw, &doc)
}

/// Remove a `[[provider]]` entry by id.
///
/// Returns an error if no entry with that id exists.
pub fn remove_provider(config_path: &Path, id: &str) -> Result<()> {
    let raw = read_or_empty(config_path)?;
    let doc = without_provider(config_path, &raw, id)?;
    write_doc(config_path, &raw, &doc)
}

/// Remove only the provider validated in this snapshot of the root document.
pub fn remove_matching_provider(
    config_path: &Path,
    expected: &crate::config::ProviderEntry,
) -> Result<()> {
    use std::io::Read;
    let source = std::fs::File::options()
        .read(true)
        .write(true)
        .open(config_path)?;
    let mut raw = zeroize::Zeroizing::new(String::new());
    (&source)
        .take(crate::config_load::MAX_FILE_BYTES + 1)
        .read_to_string(&mut raw)?;
    anyhow::ensure!(
        raw.len() as u64 <= crate::config_load::MAX_FILE_BYTES,
        "config too large"
    );
    let before = detach::fingerprint(&source, raw.as_bytes())?;
    ensure_matching_provider(config_path, &raw, expected)?;
    let updated = without_provider(config_path, &raw, &expected.id)?.to_string();
    let (path, tmp) = prepare_doc(config_path, &updated, Some(source))?;
    anyhow::ensure!(
        config_edit_path(config_path)? == path,
        "config target changed during detach"
    );
    detach::publish(&path, before, &updated, tmp)?;
    anyhow::ensure!(
        config_edit_path(config_path)? == path,
        "config target changed during detach"
    );
    Ok(())
}

fn ensure_matching_provider(
    config_path: &Path,
    raw: &str,
    expected: &crate::config::ProviderEntry,
) -> Result<()> {
    let root: crate::config::Config =
        serde_path_to_error::deserialize(toml::de::Deserializer::parse(raw).map_err(|error| {
            crate::config_diagnostic::syntax_error(config_path, raw, error.span())
        })?)
        .map_err(|error| crate::config_diagnostic::typed_error(config_path, error.path()))?;
    let current = root
        .provider
        .iter()
        .find(|entry| entry.id == expected.id)
        .context("provider disappeared from root config during detach")?;
    anyhow::ensure!(
        current.effective_settings()? == expected.effective_settings()?,
        "provider changed during detach; retry"
    );
    Ok(())
}

pub fn check_provider_removable(
    config_path: &Path,
    expected: &crate::config::ProviderEntry,
) -> Result<()> {
    let raw = read_or_empty(config_path)?;
    let id = &expected.id;
    without_provider(config_path, &raw, id).context("provider must be removable from the root config; edit the defining include for an inherited provider")?;
    ensure_matching_provider(config_path, &raw, expected)?;
    std::fs::OpenOptions::new().write(true).open(config_path)?;
    Ok(())
}

fn parse_document(config_path: &Path, raw: &str) -> Result<DocumentMut> {
    raw.parse().map_err(|error: toml_edit::TomlError| {
        crate::config_diagnostic::syntax_error(config_path, raw, error.span())
    })
}

fn without_provider(config_path: &Path, raw: &str, id: &str) -> Result<DocumentMut> {
    let mut doc = parse_document(config_path, raw)?;
    remove_array_entry(&mut doc, "provider", id, config_path)?;
    if doc.contains_key("include") && !doc.contains_key("provider") {
        doc["provider"] = value(toml_edit::Array::new());
    }
    Ok(doc)
}

/// Enable or disable a `[[provider]]` entry by id.
///
/// When `enabled` is `true` the field is removed from the entry entirely
/// (it defaults to true when absent), keeping the common case clean.
/// When `false`, the field is set explicitly.
pub fn set_provider_enabled(config_path: &Path, id: &str, enabled: bool) -> Result<()> {
    let _lock = lock_config(config_path)?;
    let raw = read_or_empty(config_path)?;
    let mut doc = parse_document(config_path, &raw)?;

    let array = doc
        .get_mut("provider")
        .and_then(|item| item.as_array_of_tables_mut())
        .with_context(|| format!("no providers configured in {}", config_path.display()))?;

    let idx = (0..array.len()).find(|&i| {
        array
            .get(i)
            .and_then(|t| t.get("id"))
            .and_then(|v| v.as_str())
            == Some(id)
    });

    let Some(idx) = idx else {
        bail!("provider '{id}' not found in {}", config_path.display());
    };

    let table = array
        .get_mut(idx)
        .context("provider entry disappeared unexpectedly")?;
    if enabled {
        table.remove("enabled");
    } else {
        table["enabled"] = value(false);
    }

    write_doc(config_path, &raw, &doc)
}

/// Return the known required option keys for a given provider kind.
///
/// Used by `rosec provider add` to prompt for missing options interactively.
/// Only covers built-in kinds; discovered WASM plugin kinds get their
/// requirements from the plugin manifest (see `PluginRegistry`).
pub fn required_options_for_kind(_kind: &str) -> &'static [(&'static str, &'static str)] {
    &[]
}

/// Return the optional option keys for a given provider kind.
///
/// Only covers built-in kinds; discovered WASM plugin kinds get their
/// options from the plugin manifest (see `PluginRegistry`).
pub fn optional_options_for_kind(_kind: &str) -> &'static [(&'static str, &'static str)] {
    &[]
}

/// The list of built-in provider kind strings.
///
/// WASM plugin kinds (e.g. `bitwarden-pm`, `bitwarden-sm`) are discovered
/// dynamically from the plugin registry and are not included here.
pub const KNOWN_KINDS: &[&str] = &["local"];

/// Set a single dotted-path value in the config file.
///
/// The key must be of the form `"section.field"` (exactly one dot).
/// The file is created if it does not exist.  Existing comments and
/// unrelated sections are preserved via `toml_edit`.
///
/// `value_str` is always written as the appropriate TOML type:
/// - `"true"` / `"false"` → boolean
/// - All-digit string → integer
/// - Anything else → string
pub fn set_value(config_path: &Path, key: &str, value_str: &str) -> Result<()> {
    let (section, field) = key
        .split_once('.')
        .with_context(|| format!("key must be 'section.field', got: {key}"))?;

    let _lock = lock_config(config_path)?;
    let raw = read_or_empty(config_path)?;
    let mut doc = parse_document(config_path, &raw)?;

    let table = doc
        .entry(section)
        .or_insert_with(|| {
            let mut t = toml_edit::Table::new();
            t.set_implicit(false);
            Item::Table(t)
        })
        .as_table_mut()
        .with_context(|| format!("'{section}' exists but is not a table"))?;

    let item = if key == "service.pam_allowed_providers" {
        use crate::config::ProviderClass;
        use serde::Deserialize;
        let classes = toml::de::ValueDeserializer::parse(value_str)
            .and_then(Vec::<ProviderClass>::deserialize)
            .map_err(|_| crate::config_diagnostic::pam_error(config_path))?;
        value(
            classes
                .into_iter()
                .map(ProviderClass::as_str)
                .collect::<toml_edit::Array>(),
        )
    } else {
        parse_toml_value(value_str)
    };
    table[field] = item;

    write_doc(config_path, &raw, &doc)
}

/// Parse a string into a `toml_edit::Item`, choosing the most specific type.
fn parse_toml_value(s: &str) -> Item {
    match s {
        "true" => value(true),
        "false" => value(false),
        s if s.parse::<i64>().is_ok() => value(s.parse::<i64>().unwrap()),
        s => value(s),
    }
}

/// Convenience wrapper: add a `kind = "local"` provider entry.
///
/// This is a thin wrapper over [`add_provider`] that constructs the
/// appropriate option list for a local vault.
pub fn add_local_provider(
    config_path: &Path,
    id: &str,
    vault_path: &str,
    collection: Option<&str>,
) -> Result<()> {
    let mut options: Vec<(String, String)> = vec![("path".into(), vault_path.into())];
    if let Some(col) = collection {
        options.push(("collection".into(), col.into()));
    }
    add_provider(config_path, id, "local", &options)
}

/// Remove a `[[key]]` entry whose `id` field matches the given value.
///
/// Finds all matching entries, removes them in reverse index order (to keep
/// earlier indices stable), and removes the top-level key entirely when the
/// array becomes empty.
fn remove_array_entry(
    doc: &mut DocumentMut,
    key: &str,
    id: &str,
    config_path: &Path,
) -> Result<()> {
    let array = match doc
        .get_mut(key)
        .and_then(|item| item.as_array_of_tables_mut())
    {
        Some(a) => a,
        None => bail!("no {key}s configured in {}", config_path.display()),
    };

    let before = array.len();

    // toml_edit ArrayOfTables doesn't have retain(); collect indices to remove.
    let indices_to_remove: Vec<usize> = (0..array.len())
        .filter(|&i| {
            array
                .get(i)
                .and_then(|t| t.get("id"))
                .and_then(|v| v.as_str())
                == Some(id)
        })
        .collect();

    if indices_to_remove.is_empty() {
        bail!("{key} '{id}' not found in {}", config_path.display());
    }

    // Remove in reverse order so earlier indices stay valid.
    for i in indices_to_remove.into_iter().rev() {
        array.remove(i);
    }

    let after = array.len();

    // If the array is now empty, remove the key entirely so the file stays clean.
    if after == 0 {
        doc.remove(key);
    }

    tracing::debug!(
        removed = before - after,
        config = %config_path.display(),
        "removed {key} '{id}' from config"
    );

    Ok(())
}

fn read_or_empty(path: &Path) -> Result<String> {
    if path.exists() {
        std::fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))
    } else {
        Ok(String::new())
    }
}

/// Iterate over the provider IDs present in a parsed config document.
pub fn provider_ids(doc: &DocumentMut) -> impl Iterator<Item = &str> {
    doc.get("provider")
        .and_then(|item| item.as_array_of_tables())
        .into_iter()
        .flat_map(|aot| aot.iter())
        .filter_map(|t| t.get("id")?.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    fn tmp() -> TempDir {
        tempfile::tempdir().unwrap()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn atomic_edit_preserves_extended_access_acl() {
        use rustix::fs::{XattrFlags, fgetxattr, fsetxattr};
        let dir = tmp();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "[[provider]]\nid='work'\nkind='local'\n").unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let name = "system.posix_acl_access";
        // Linux ACL version 2 with one named user and a restricted owning group.
        let mut acl = 2u32.to_le_bytes().to_vec();
        for (tag, perms, id) in [
            (1u16, 6u16, u32::MAX),
            (2, 4, 45678),
            (4, 0, u32::MAX),
            (16, 4, u32::MAX),
            (32, 0, u32::MAX),
        ] {
            acl.extend(tag.to_le_bytes());
            acl.extend(perms.to_le_bytes());
            acl.extend(id.to_le_bytes());
        }
        match fsetxattr(&file, name, &acl, XattrFlags::empty()) {
            Ok(()) => (),
            Err(rustix::io::Errno::NOTSUP) => return,
            Err(error) => panic!("could not set fixture ACL: {error}"),
        }
        remove_provider(&path, "work").unwrap();
        let mut actual = vec![0; acl.len()];
        let len = fgetxattr(
            std::fs::File::open(path).unwrap(),
            name,
            actual.as_mut_slice(),
        )
        .unwrap();
        assert_eq!(&actual[..len], acl.as_slice());
    }

    #[test]
    fn detach_uses_the_same_sm_cache_default_as_the_loader() {
        let dir = tmp();
        let path = dir.path().join("config.toml");
        fs::write(&path, "[[provider]]\nid='work'\nkind='bitwarden-sm'\n").unwrap();
        let entry = crate::config_load::load(&path)
            .unwrap()
            .config
            .provider
            .remove(0);
        assert!(!entry.offline_cache_enabled());
        remove_matching_provider(&path, &entry).unwrap();
        assert!(
            crate::config_load::load(&path)
                .unwrap()
                .config
                .provider
                .is_empty()
        );
    }

    #[test]
    fn concurrent_replacement_survives_detach() {
        let dir = tmp();
        let path = dir.path().join("config.toml");
        let raw = "[[provider]]\nid='work'\nkind='local'\npath='first'\n";
        fs::write(&path, raw).unwrap();
        let expected = crate::config_load::load(&path)
            .unwrap()
            .config
            .provider
            .remove(0);
        let edit = without_provider(&path, raw, "work").unwrap();
        let replacement = raw.replace("first", "second");
        fs::write(&path, &replacement).unwrap();
        assert!(remove_matching_provider(&path, &expected).is_err());
        assert!(write_doc(&path, raw, &edit).is_err());
        assert_eq!(fs::read_to_string(path).unwrap(), replacement);
    }

    #[test]
    fn removal_preserves_symlink_mode_and_override_of_included_providers() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = tmp();
        let target = dir.path().join("actual.toml");
        let root = dir.path().join("config.toml");
        let provider = "[[provider]]\nid='work'\nkind='bitwarden-pm'\n";
        std::fs::write(dir.path().join("shared.toml"), provider).unwrap();
        std::fs::write(&target, format!("include=['shared.toml']\n{provider}")).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o640)).unwrap();
        symlink(&target, &root).unwrap();
        remove_provider(&root, "work").unwrap();
        assert!(root.is_symlink());
        assert_eq!(
            target.metadata().unwrap().permissions().mode() & 0o777,
            0o640
        );
        assert!(
            crate::config_load::load(&root)
                .unwrap()
                .config
                .provider
                .is_empty()
        );
        add_provider(&root, "replacement", "local", &[]).unwrap();
        let entries = crate::config_load::load(&root).unwrap().config.provider;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].id, "replacement");
    }

    #[test]
    fn add_provider_creates_file() {
        let dir = tmp();
        let path = dir.path().join("config.toml");
        add_provider(
            &path,
            "bw1",
            "bitwarden-pm",
            &[("email".into(), "a@b.com".into())],
        )
        .unwrap();
        let contents = fs::read_to_string(&path).unwrap();
        assert!(contents.contains("id = \"bw1\""));
        assert!(contents.contains("kind = \"bitwarden-pm\""));
        assert!(contents.contains("email = \"a@b.com\""));
    }

    #[test]
    fn add_provider_rejects_duplicate_id() {
        let dir = tmp();
        let path = dir.path().join("config.toml");
        add_provider(&path, "bw1", "bitwarden-pm", &[]).unwrap();
        let err = add_provider(&path, "bw1", "bitwarden-pm", &[]).unwrap_err();
        assert!(err.to_string().contains("already exists"));
    }

    #[test]
    fn add_multiple_providers_same_kind() {
        let dir = tmp();
        let path = dir.path().join("config.toml");
        add_provider(
            &path,
            "bw1",
            "bitwarden-pm",
            &[("email".into(), "a@b.com".into())],
        )
        .unwrap();
        add_provider(
            &path,
            "bw2",
            "bitwarden-pm",
            &[("email".into(), "b@b.com".into())],
        )
        .unwrap();
        let contents = fs::read_to_string(&path).unwrap();
        assert!(contents.contains("id = \"bw1\""));
        assert!(contents.contains("id = \"bw2\""));
    }

    #[test]
    fn remove_provider_by_id() {
        let dir = tmp();
        let path = dir.path().join("config.toml");
        add_provider(&path, "bw1", "bitwarden-pm", &[]).unwrap();
        add_provider(&path, "bw2", "bitwarden-pm", &[]).unwrap();
        remove_provider(&path, "bw1").unwrap();
        let contents = fs::read_to_string(&path).unwrap();
        assert!(!contents.contains("id = \"bw1\""));
        assert!(contents.contains("id = \"bw2\""));
    }

    #[test]
    fn remove_last_provider_cleans_key() {
        let dir = tmp();
        let path = dir.path().join("config.toml");
        add_provider(&path, "bw1", "bitwarden-pm", &[]).unwrap();
        remove_provider(&path, "bw1").unwrap();
        let contents = fs::read_to_string(&path).unwrap();
        assert!(!contents.contains("bw1"));
        assert!(!contents.contains("[[provider]]"));
    }

    #[test]
    fn remove_nonexistent_provider_errors() {
        let dir = tmp();
        let path = dir.path().join("config.toml");
        let err = remove_provider(&path, "ghost").unwrap_err();
        assert!(err.to_string().contains("not found") || err.to_string().contains("no providers"));
    }

    #[test]
    fn preserves_existing_content() {
        let dir = tmp();
        let path = dir.path().join("config.toml");
        fs::write(
            &path,
            "# my comment\n[service]\ndedup_strategy = \"priority\"\n",
        )
        .unwrap();
        add_provider(&path, "bw1", "bitwarden-pm", &[]).unwrap();
        let contents = fs::read_to_string(&path).unwrap();
        assert!(contents.contains("# my comment"));
        assert!(contents.contains("dedup_strategy = \"priority\""));
        assert!(contents.contains("id = \"bw1\""));
    }

    #[test]
    fn add_local_provider_creates_file() {
        let dir = tmp();
        let path = dir.path().join("config.toml");
        add_local_provider(
            &path,
            "personal",
            "~/.local/share/rosec/vaults/personal.vault",
            None,
        )
        .unwrap();
        let contents = fs::read_to_string(&path).unwrap();
        assert!(contents.contains("[[provider]]"));
        assert!(contents.contains("id = \"personal\""));
        assert!(contents.contains("kind = \"local\""));
        assert!(contents.contains("path = \"~/.local/share/rosec/vaults/personal.vault\""));
    }

    #[test]
    fn add_local_provider_with_collection() {
        let dir = tmp();
        let path = dir.path().join("config.toml");
        add_local_provider(&path, "work", "/mnt/work.vault", Some("work")).unwrap();
        let contents = fs::read_to_string(&path).unwrap();
        assert!(contents.contains("collection = \"work\""));
    }

    #[test]
    fn add_local_provider_rejects_duplicate_id() {
        let dir = tmp();
        let path = dir.path().join("config.toml");
        add_local_provider(&path, "v1", "/tmp/v1.vault", None).unwrap();
        let err = add_local_provider(&path, "v1", "/tmp/v1b.vault", None).unwrap_err();
        assert!(err.to_string().contains("already exists"));
    }

    #[test]
    fn add_local_provider_rejects_id_colliding_with_external() {
        let dir = tmp();
        let path = dir.path().join("config.toml");
        add_provider(&path, "shared-id", "bitwarden-pm", &[]).unwrap();
        let err = add_local_provider(&path, "shared-id", "/tmp/v.vault", None).unwrap_err();
        assert!(err.to_string().contains("already exists"));
    }

    #[test]
    fn remove_local_provider_by_id() {
        let dir = tmp();
        let path = dir.path().join("config.toml");
        add_local_provider(&path, "v1", "/tmp/v1.vault", None).unwrap();
        add_local_provider(&path, "v2", "/tmp/v2.vault", None).unwrap();
        remove_provider(&path, "v1").unwrap();
        let contents = fs::read_to_string(&path).unwrap();
        assert!(!contents.contains("id = \"v1\""));
        assert!(contents.contains("id = \"v2\""));
    }

    #[test]
    fn remove_last_local_provider_cleans_key() {
        let dir = tmp();
        let path = dir.path().join("config.toml");
        add_local_provider(&path, "v1", "/tmp/v1.vault", None).unwrap();
        remove_provider(&path, "v1").unwrap();
        let contents = fs::read_to_string(&path).unwrap();
        assert!(!contents.contains("v1"));
        assert!(!contents.contains("[[provider]]"));
    }

    #[test]
    fn remove_nonexistent_local_provider_errors() {
        let dir = tmp();
        let path = dir.path().join("config.toml");
        let err = remove_provider(&path, "ghost").unwrap_err();
        assert!(err.to_string().contains("not found") || err.to_string().contains("no providers"));
    }

    #[test]
    fn mixed_local_and_external_providers_preserved() {
        let dir = tmp();
        let path = dir.path().join("config.toml");
        add_local_provider(&path, "local", "/tmp/local.vault", None).unwrap();
        add_provider(
            &path,
            "bw1",
            "bitwarden-pm",
            &[("email".into(), "a@b.com".into())],
        )
        .unwrap();
        let contents = fs::read_to_string(&path).unwrap();
        assert!(contents.contains("[[provider]]"));
        assert!(contents.contains("id = \"local\""));
        assert!(contents.contains("id = \"bw1\""));

        // Remove the local provider, external should remain.
        remove_provider(&path, "local").unwrap();
        let contents = fs::read_to_string(&path).unwrap();
        assert!(contents.contains("[[provider]]"));
        assert!(contents.contains("id = \"bw1\""));
    }

    #[test]
    fn disable_provider_adds_enabled_false() {
        let dir = tmp();
        let path = dir.path().join("config.toml");
        add_provider(&path, "bw1", "bitwarden-pm", &[]).unwrap();
        set_provider_enabled(&path, "bw1", false).unwrap();
        let contents = fs::read_to_string(&path).unwrap();
        assert!(contents.contains("enabled = false"));
    }

    #[test]
    fn enable_provider_removes_enabled_field() {
        let dir = tmp();
        let path = dir.path().join("config.toml");
        add_provider(&path, "bw1", "bitwarden-pm", &[]).unwrap();
        set_provider_enabled(&path, "bw1", false).unwrap();
        assert!(
            fs::read_to_string(&path)
                .unwrap()
                .contains("enabled = false")
        );
        set_provider_enabled(&path, "bw1", true).unwrap();
        let contents = fs::read_to_string(&path).unwrap();
        assert!(!contents.contains("enabled"));
    }

    #[test]
    fn enable_disable_nonexistent_provider_errors() {
        let dir = tmp();
        let path = dir.path().join("config.toml");
        add_provider(&path, "bw1", "bitwarden-pm", &[]).unwrap();
        let err = set_provider_enabled(&path, "ghost", false).unwrap_err();
        assert!(err.to_string().contains("not found"));
    }
}

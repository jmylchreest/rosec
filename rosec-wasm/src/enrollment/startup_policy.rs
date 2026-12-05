//! Quarantine cache policies that could not be committed at daemon startup.
//! Keep the recovery record outside the enrollment tree so an outage of that
//! tree cannot make an old snapshot eligible after restart or a config edit.
use super::*;
use std::collections::{BTreeSet, HashSet};

#[derive(Serialize, Deserialize)]
struct Pending {
    id: String,
    binding: Option<[u8; 32]>,
    // When the original physical account was unknown, each recovered device
    // must have its own successful explicit disable. One cannot clear another.
    acknowledged: BTreeSet<[u8; 32]>,
}

impl Pending {
    fn blocks(&self, binding: &[u8; 32]) -> bool {
        match self.binding {
            Some(target) => target == *binding,
            None => !self.acknowledged.contains(binding),
        }
    }
}

fn journal(dir: &Path) -> Result<PathBuf> {
    Ok(cache::data_directory()?
        .join("pending-cache-policy")
        .join(dir.file_name().context("missing configuration scope")?)
        .join("accounts.json"))
}

fn load(path: &Path) -> Result<Vec<Pending>> {
    match crate::bounded_file::read(path, 4 * 1024 * 1024) {
        Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error.into()),
    }
}

fn save(path: &Path, pending: &[Pending]) -> Result<()> {
    if pending.is_empty() {
        return unlink(path);
    }
    let staged = stage_record(path, &pending)?;
    ensure!(
        staged.as_file().metadata()?.len() <= 4 * 1024 * 1024,
        "pending policy journal is too large"
    );
    staged.persist(path)?;
    sync_record_directory(path.parent().context("missing pending policy directory")?)
}

pub(super) fn blocks(dir: &Path, record: &str, binding: &[u8; 32]) -> Result<bool> {
    Ok(load(&journal(dir)?)?
        .iter()
        .any(|pending| record_name(&pending.id) == record && pending.blocks(binding)))
}

/// Transfer a restriction to the ordinary revocation journal before retiring
/// its independent record. Both sides are idempotent across a crash.
fn transfer(dir: &Path, pending: &Pending, binding: &[u8; 32]) -> Result<()> {
    let _enrollments = lock(dir)?;
    let record = record_name(&pending.id);
    let owner = read_record::<Owner>(&dir.join(format!("{record}.owner")))?;
    let receipt = read_record::<LogoutRecord>(&LogoutReceipt::path(dir, &record)?)?;
    let mut batch = Revocations::load(dir)?;
    let nonce = owner
        .filter(|owner| owner.binding == *binding)
        .map(|owner| owner.nonce);
    batch.record(dir, binding, &pending.id, nonce)?;
    if let Some(nonce) = receipt
        .filter(|receipt| receipt.binding == Some(*binding))
        .and_then(|receipt| receipt.owner)
    {
        batch.record(dir, binding, &pending.id, Some(nonce))?;
    }
    Ok(())
}

/// On first startup there is no running configuration to retain. Persist the
/// affected accounts and let independent providers start. During reload, pass
/// the running configuration and its currently deferred providers. Only their
/// unchanged, durably fenced disables can wait while other changes take effect.
pub fn prepare_daemon_cache_policy<'a>(
    root: &Path,
    config: &Config,
    policy_for: &impl Fn(&str) -> Option<&'a PluginPolicy>,
    running: Option<(&Config, &HashSet<String>)>,
) -> Result<HashSet<String>> {
    if !config
        .provider
        .iter()
        .any(|entry| crate::login_slot_policy::configured_binding(entry).is_some())
    {
        return Ok(HashSet::new());
    }
    // Old snapshots have no config or account identity. Only their owner can
    // decide whether a namesake in another configuration still needs the file.
    for entry in &config.provider {
        if !entry.offline_cache_enabled()
            && crate::login_slot_policy::configured_binding(entry).is_some()
            && let Ok(path) = cache::legacy_vault_path(&entry.id)
            && path.is_file()
        {
            tracing::warn!(provider = %entry.id, path = %path.display(),
                "legacy offline snapshot remains; confirm its ownership and use the provider purge-legacy-cache operation");
        }
    }
    let result = record_cache_revocations_with_policies(root, config, policy_for);
    let recorded = result.is_ok();
    match recover(root, config, policy_for, running, result) {
        Err(error) if recorded => {
            // The current policy is already durable. Until the older recovery
            // record can be read, keep its possible owners isolated.
            tracing::warn!(%error, "cannot check earlier cache policies; deferring managed providers");
            Ok(config
                .provider
                .iter()
                .filter(|entry| crate::login_slot_policy::configured_binding(entry).is_some())
                .map(|entry| entry.id.clone())
                .collect())
        }
        result => result,
    }
}

fn recover<'a>(
    root: &Path,
    config: &Config,
    policy_for: &impl Fn(&str) -> Option<&'a PluginPolicy>,
    running: Option<(&Config, &HashSet<String>)>,
    result: Result<()>,
) -> Result<HashSet<String>> {
    let recorded = result.is_ok();
    let dir = directory(root)?;
    let path = journal(&dir)?;
    if !path.try_exists()? && (recorded || running.is_some()) {
        result?;
        return Ok(HashSet::new());
    }

    let _guard = lock(path.parent().context("missing pending policy directory")?)?;
    let mut pending = load(&path)?;
    let current = rosec_core::config_load::load(root)?.config;
    ensure!(
        serde_json::to_value(&current)? == serde_json::to_value(config)?,
        "configuration changed during revocation"
    );

    if let (Err(error), Some((active, blocked))) = (&result, running) {
        // Only skip a disable already fenced for this running declaration and account.
        // Validate and atomically publish every other obligation in the proposed config.
        let mut deferred = HashSet::new();
        for entry in config
            .provider
            .iter()
            .filter(|entry| !entry.offline_cache_enabled() && blocked.contains(&entry.id))
        {
            if !active.provider.iter().any(|old| {
                old.id == entry.id
                    && old.kind == entry.kind
                    && !old.offline_cache_enabled()
                    && crate::policy::guest_options_for_entry(old)
                        == crate::policy::guest_options_for_entry(entry)
            }) {
                continue;
            }
            let physical =
                cache_policy::scoped_snapshot_binding(root, entry, policy_for(&entry.kind)).ok();
            if pending.iter().any(|item| {
                item.id == entry.id && item.binding == physical && item.acknowledged.is_empty()
            }) {
                deferred.insert(&entry.id);
            }
        }
        if deferred.is_empty() {
            anyhow::bail!("{error:#}");
        }
        cache_policy::record_selected(root, config, policy_for, |entry| {
            !deferred.contains(&entry.id)
        })?;
        sync_record_directory(path.parent().context("missing pending policy directory")?)?;
    } else if let Err(error) = result {
        tracing::warn!(%error, "deferring cache policies until their account and storage are available");
        let mut changed = false;
        for entry in config
            .provider
            .iter()
            .filter(|entry| !entry.offline_cache_enabled())
        {
            if crate::login_slot_policy::configured_binding(entry).is_none() {
                continue;
            }
            let binding =
                cache_policy::scoped_snapshot_binding(root, entry, policy_for(&entry.kind)).ok();
            if let Some(prior) = pending
                .iter_mut()
                .find(|item| item.id == entry.id && item.binding == binding)
            {
                changed |= !prior.acknowledged.is_empty();
                prior.acknowledged.clear();
            } else {
                pending.push(Pending {
                    id: entry.id.clone(),
                    binding,
                    acknowledged: BTreeSet::new(),
                });
                changed = true;
            }
        }
        if changed {
            save(&path, &pending)?;
        } else {
            // A prior rename may have succeeded before its directory fsync failed.
            sync_record_directory(path.parent().context("missing pending policy directory")?)?;
        }
    }

    let mut changed = false;
    let mut blocked = HashSet::new();
    pending.retain_mut(|item| {
        if let Some(target) = item.binding
            && transfer(&dir, item, &target).is_ok()
        {
            changed = true;
            return false;
        }
        let Some(entry) = config.provider.iter().find(|entry| entry.id == item.id) else {
            return true;
        };
        if crate::login_slot_policy::configured_binding(entry).is_none() {
            return true;
        }
        let actual =
            cache_policy::scoped_snapshot_binding(root, entry, policy_for(&entry.kind)).ok();
        if item.binding.is_none()
            && !entry.offline_cache_enabled()
            && let Some(binding) = actual
            && !item.acknowledged.contains(&binding)
            && (recorded || transfer(&dir, item, &binding).is_ok())
        {
            changed |= item.acknowledged.insert(binding);
        }
        if actual.is_none_or(|binding| item.blocks(&binding)) {
            blocked.insert(item.id.clone());
        }
        true
    });
    if changed {
        save(&path, &pending)?;
    }
    Ok(blocked)
}
